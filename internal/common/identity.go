package common

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

func GenerateSignKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(nil)
}

func GenerateDHKeypair() (*[32]byte, *[32]byte, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return nil, nil, fmt.Errorf("generate DH private key: %w", err)
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, nil, fmt.Errorf("compute DH public key: %w", err)
	}
	var pubArr [32]byte
	copy(pubArr[:], pub)
	return &priv, &pubArr, nil
}

func DHSharedSecret(privateKey *[32]byte, publicKey *[32]byte) ([]byte, error) {
	shared, err := curve25519.X25519(privateKey[:], publicKey[:])
	if err != nil {
		return nil, fmt.Errorf("X25519 DH: %w", err)
	}
	return shared, nil
}

func EncryptKeyWithSharedSecret(plainKey []byte, sharedSecret []byte) (string, error) {
	h := hkdf.New(sha256.New, sharedSecret, []byte("goremote-enc-key-exchange-v1"), nil)
	encKey := make([]byte, 32)
	if _, err := h.Read(encKey); err != nil {
		return "", fmt.Errorf("hkdf derive: %w", err)
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return "", fmt.Errorf("aes cipher: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("gcm: %w", err)
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("nonce: %w", err)
	}

	ciphertext := aead.Seal(nonce, nonce, plainKey, nil)
	return hex.EncodeToString(ciphertext), nil
}

func DecryptKeyWithSharedSecret(encHex string, sharedSecret []byte) ([]byte, error) {
	ciphertext, err := hex.DecodeString(encHex)
	if err != nil {
		return nil, fmt.Errorf("hex decode: %w", err)
	}

	h := hkdf.New(sha256.New, sharedSecret, []byte("goremote-enc-key-exchange-v1"), nil)
	encKey := make([]byte, 32)
	if _, err := h.Read(encKey); err != nil {
		return nil, fmt.Errorf("hkdf derive: %w", err)
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}

	nonceSize := aead.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plainKey, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}

	return plainKey, nil
}

func GenerateEncKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

func SignTimestamp(privKey ed25519.PrivateKey, clientID string, timestamp int64) ([]byte, error) {
	msg := fmt.Sprintf("%s:%d", clientID, timestamp)
	return ed25519.Sign(privKey, []byte(msg)), nil
}

func VerifyTimestamp(pubKey ed25519.PublicKey, clientID string, timestamp int64, signature []byte) bool {
	msg := fmt.Sprintf("%s:%d", clientID, timestamp)
	return ed25519.Verify(pubKey, []byte(msg), signature)
}

// 新设备注册的签名消息域：与 reauth 的 client_id:timestamp 分开，避免一份
// 签名在两种语境下互相冒用。所有字符串字段用长度前缀拼接，防止分隔符注入。
func deviceRegistrationMessage(devicePubkey, deviceDHPubkey, hostname, osName string, timestamp int64) string {
	return fmt.Sprintf("goremote-device-register-v1|%d:%s|%d:%s|%d:%s|%d:%s|%d",
		len(devicePubkey), devicePubkey,
		len(deviceDHPubkey), deviceDHPubkey,
		len(hostname), hostname,
		len(osName), osName,
		timestamp)
}

// SignDeviceRegistration 证明注册方持有 device_pubkey 对应的 ed25519 私钥，
// 并绑定本次提交的 DH 公钥、主机信息与时间戳，防止待审批记录被同公钥覆盖。
func SignDeviceRegistration(privKey ed25519.PrivateKey, devicePubkey, deviceDHPubkey, hostname, osName string, timestamp int64) []byte {
	msg := deviceRegistrationMessage(devicePubkey, deviceDHPubkey, hostname, osName, timestamp)
	return ed25519.Sign(privKey, []byte(msg))
}

// VerifyDeviceRegistration 验证新设备注册签名。
func VerifyDeviceRegistration(pubKey ed25519.PublicKey, devicePubkey, deviceDHPubkey, hostname, osName string, timestamp int64, signature []byte) bool {
	msg := deviceRegistrationMessage(devicePubkey, deviceDHPubkey, hostname, osName, timestamp)
	return ed25519.Verify(pubKey, []byte(msg), signature)
}

func IsTimestampValid(timestamp int64, maxDrift time.Duration) bool {
	now := time.Now().Unix()
	diff := now - TimestampUnixSeconds(timestamp)
	if diff < 0 {
		diff = -diff
	}
	return diff <= int64(maxDrift.Seconds())
}

// TimestampUnixSeconds 把设备上报的时间戳归一到 Unix 秒。老 agent 发的是
// 纳秒（UnixNano），服务端的时钟漂移判定和重放窗口都必须按秒比较。
func TimestampUnixSeconds(timestamp int64) int64 {
	switch {
	case timestamp > 1_000_000_000_000_000_00:
		return timestamp / 1_000_000_000
	case timestamp > 1_000_000_000_000_00:
		return timestamp / 1_000_000
	case timestamp > 1_000_000_000_000:
		return timestamp / 1_000
	default:
		return timestamp
	}
}

func SignServerKeyPayload(privKey ed25519.PrivateKey, clientID string, encEnabled bool, serverDHPubkey, encKeyEncrypted string) ([]byte, error) {
	msg := serverKeyPayloadMessage(clientID, encEnabled, serverDHPubkey, encKeyEncrypted)
	return ed25519.Sign(privKey, []byte(msg)), nil
}

func VerifyServerKeyPayload(pubKey ed25519.PublicKey, clientID string, encEnabled bool, serverDHPubkey, encKeyEncrypted string, signature []byte) bool {
	msg := serverKeyPayloadMessage(clientID, encEnabled, serverDHPubkey, encKeyEncrypted)
	return ed25519.Verify(pubKey, []byte(msg), signature)
}

func serverKeyPayloadMessage(clientID string, encEnabled bool, serverDHPubkey, encKeyEncrypted string) string {
	return fmt.Sprintf("%s:%t:%s:%s", clientID, encEnabled, serverDHPubkey, encKeyEncrypted)
}

func serverKeyPayloadMessageFresh(clientID string, encEnabled bool, serverDHPubkey, encKeyEncrypted string, timestamp int64) string {
	return fmt.Sprintf("%s:%t:%s:%s:%d", clientID, encEnabled, serverDHPubkey, encKeyEncrypted, timestamp)
}

// SignServerKeyPayloadFresh 在旧签名消息后追加签发时间戳，供声明 CapKeyFresh
// 的新 agent 校验消息新鲜度（防旧 register_ok/register_update 重放）。
func SignServerKeyPayloadFresh(privKey ed25519.PrivateKey, clientID string, encEnabled bool, serverDHPubkey, encKeyEncrypted string, timestamp int64) ([]byte, error) {
	msg := serverKeyPayloadMessageFresh(clientID, encEnabled, serverDHPubkey, encKeyEncrypted, timestamp)
	return ed25519.Sign(privKey, []byte(msg)), nil
}

func VerifyServerKeyPayloadFresh(pubKey ed25519.PublicKey, clientID string, encEnabled bool, serverDHPubkey, encKeyEncrypted string, timestamp int64, signature []byte) bool {
	msg := serverKeyPayloadMessageFresh(clientID, encEnabled, serverDHPubkey, encKeyEncrypted, timestamp)
	return ed25519.Verify(pubKey, []byte(msg), signature)
}

func EncodePrivateKey(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key)
}

func DecodePrivateKey(hexStr string) (ed25519.PrivateKey, error) {
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key size: %d", len(b))
	}
	return ed25519.PrivateKey(b), nil
}

func EncodePublicKey(key ed25519.PublicKey) string {
	return hex.EncodeToString(key)
}

func DecodePublicKey(hexStr string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key size: %d", len(b))
	}
	return ed25519.PublicKey(b), nil
}

func EncodeBytes(b []byte) string {
	return hex.EncodeToString(b)
}

func DecodeBytes(hexStr string) ([]byte, error) {
	return hex.DecodeString(hexStr)
}
