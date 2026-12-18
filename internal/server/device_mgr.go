package server

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/google/uuid"

	"goremote/internal/common"
)

const (
	deviceStatusPending    = "pending"
	deviceStatusAuthorized = "authorized"
	maxPendingDevices      = 256
	maxSeenReauthEntries   = 8192

	// pendingDeviceTTL 是待审批设备的存活时间。pending 记录会持久化且不会
	// 自行过期，匿名来源按注册限速能把 256 条填满，之后所有新设备都会被
	// maxPendingDevices 挡住；24h 足够覆盖「设备提交后管理员第二天才审批」。
	pendingDeviceTTL = 24 * time.Hour
)

var (
	// errDeviceDHKeyMismatch 表示 reauth 携带的 DH 公钥与审批时绑定的不一致。
	// 设备记录里的 DH 公钥决定服务端把隧道密钥封装给谁，审批之后不可变，
	// 任何差异都只能走重新审批，不能在 reauth 里覆盖。
	errDeviceDHKeyMismatch = errors.New("device dh pubkey mismatch")
	// errDeviceDHKeyCorrupt 表示记录里的 DH 公钥无法解析：此时无法判断两者
	// 是否一致，必须 fail closed，绝不按它重新封装密钥。
	errDeviceDHKeyCorrupt = errors.New("stored device dh pubkey is corrupt")
	// errReauthReplayed 表示签名已在有效期内使用过（重放）。
	errReauthReplayed = errors.New("reauth signature replayed")
	// errReplayCacheFull 表示重放缓存中全是未过期条目，拒绝新报文而不是驱逐
	// 未过期签名（驱逐会重新打开重放窗口）。
	errReplayCacheFull = errors.New("signature replay cache is full")
	// errRegistrationClockSkew 表示新注册报文签名有效但时间戳超窗。
	errRegistrationClockSkew = errors.New("registration timestamp outside the allowed window")
	// errReauthInvalidSignature 表示 reauth 报文签名缺失、格式错误或验签失败。
	errReauthInvalidSignature = errors.New("reauth signature verification failed")
	// API 层用于区分 404 / 409 / 500 的状态机错误。
	errDeviceNotFound      = errors.New("device not found")
	errDeviceNotPending    = errors.New("device is not pending")
	errDeviceNotAuthorized = errors.New("device is not authorized")
)

// reauthTimestampWindow 是 reauth 时间戳允许的双向偏差。超出后不再降级成
// 新注册：那会把「设备时钟漂移」变成「身份丢失 + 需要重新审批」。
const reauthTimestampWindow = 5 * time.Minute

// errReauthClockSkew 表示签名有效、但时间戳超出允许窗口。delta 是服务器
// 时间减去报文时间（正数 = 设备时钟落后，负数 = 超前），用于告诉运维差多少。
type errReauthClockSkew struct {
	delta time.Duration
}

func (e *errReauthClockSkew) Error() string {
	return fmt.Sprintf("timestamp outside the allowed window (clock skew %+ds)", int64(e.delta/time.Second))
}

// verifyDeviceDHPubkey 判定 reauth 带来的 DH 公钥能否用于本次重连。
//
// 两侧都为空是旧版未加密设备（白名单/明文路径），放行。任一侧有值就必须
// 与记录完全一致：记录为空说明审批时没绑定过公钥，凭空绑定等于把密钥交给
// 一个从未被审批过的公钥，所以按不一致处理，走重新审批。
func verifyDeviceDHPubkey(storedHex, payloadHex string) error {
	if storedHex == "" {
		if payloadHex == "" {
			return nil
		}
		return errDeviceDHKeyMismatch
	}
	storedBytes, err := hex.DecodeString(storedHex)
	if err != nil || len(storedBytes) != 32 {
		return errDeviceDHKeyCorrupt
	}
	payloadBytes, err := hex.DecodeString(payloadHex)
	if err != nil || len(payloadBytes) != 32 {
		return errDeviceDHKeyMismatch
	}
	if subtle.ConstantTimeCompare(storedBytes, payloadBytes) != 1 {
		return errDeviceDHKeyMismatch
	}
	return nil
}

type PendingConn struct {
	Client   *Client
	RemoteIP string
}

type DeviceManager struct {
	mu           sync.RWMutex
	store        *StateStore
	pendingConns map[string]*PendingConn
	cryptoMgr    *common.CryptoManager
	seenReauth   map[string]int64

	// 设备白名单按设备缓存编译结果。公网 accept 每次都要判断来源是否命中
	// 该设备的白名单，而编译 matcher 是 O(白名单条目) 的工作；缓存用
	// StateStore 的设备版本号做失效（任何设备改动都会让版本递增）。
	whitelistMu     sync.RWMutex
	whitelistGen    uint64
	whitelistCache  map[string]*ipMatcher
	whitelistHits   atomic.Int64
	whitelistMisses atomic.Int64
}

func NewDeviceManager(store *StateStore, cryptoMgr *common.CryptoManager) *DeviceManager {
	dm := &DeviceManager{
		store:          store,
		pendingConns:   make(map[string]*PendingConn),
		cryptoMgr:      cryptoMgr,
		seenReauth:     make(map[string]int64),
		whitelistCache: make(map[string]*ipMatcher),
	}

	for _, device := range store.GetAllDevices() {
		if device.Status != deviceStatusAuthorized || !device.EncEnabled {
			continue
		}
		if device.EncKey == "" || device.DeviceDHPubkey == "" {
			slog.Warn("disabling unusable encryption state for device", "device_id", device.ID)
			store.UpdateDevice(device.ID, func(d *DeviceState) { d.EncEnabled = false })
			continue
		}
		key, err := hex.DecodeString(device.EncKey)
		if err != nil {
			slog.Warn("failed to decode enc_key for device", "device_id", device.ID, "error", err)
			continue
		}
		if err := cryptoMgr.SetKey(device.ID, key); err != nil {
			slog.Warn("failed to set enc_key for device", "device_id", device.ID, "error", err)
		}
	}

	return dm
}

func validateDeviceTextField(value string, maxLen int, label string) error {
	if len(value) > maxLen {
		return fmt.Errorf("%s is too long: %d bytes (max %d)", label, len(value), maxLen)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("%s contains control or format characters", label)
		}
	}
	return nil
}

func validateDHPubkeyHex(deviceDHPubkey string) error {
	if deviceDHPubkey == "" {
		return nil
	}
	keyBytes, err := hex.DecodeString(deviceDHPubkey)
	if err != nil {
		return fmt.Errorf("invalid device dh pubkey: %w", err)
	}
	if len(keyBytes) != 32 {
		return fmt.Errorf("invalid device dh pubkey size: %d", len(keyBytes))
	}
	return nil
}

// sealEncKeyForDevice encrypts a tunnel key with X25519 ECDH + HKDF using the
// device's registered DH public key.
func sealEncKeyForDevice(device *DeviceState, encKey []byte) (string, string, error) {
	agentDHPubkey, err := hex.DecodeString(device.DeviceDHPubkey)
	if err != nil {
		return "", "", fmt.Errorf("invalid device dh pubkey: %w", err)
	}
	if len(agentDHPubkey) != 32 {
		return "", "", fmt.Errorf("invalid device dh pubkey size: %d", len(agentDHPubkey))
	}
	var agentDHPub [32]byte
	copy(agentDHPub[:], agentDHPubkey)

	serverDHPriv, serverDHPub, err := common.GenerateDHKeypair()
	if err != nil {
		return "", "", fmt.Errorf("generate server dh keypair: %w", err)
	}
	sharedSecret, err := common.DHSharedSecret(serverDHPriv, &agentDHPub)
	if err != nil {
		return "", "", fmt.Errorf("compute shared secret: %w", err)
	}
	encKeyEncrypted, err := common.EncryptKeyWithSharedSecret(encKey, sharedSecret)
	if err != nil {
		return "", "", fmt.Errorf("encrypt enc_key: %w", err)
	}
	return encKeyEncrypted, common.EncodeBytes(serverDHPub[:]), nil
}

// IPWhitelistMatcher 返回设备白名单编译后的 matcher；设备不存在或白名单为空
// 时返回 nil。结果按设备缓存，并用 StateStore.DevicesVersion 判断是否过期：
// 任何设备增删改都会让版本递增，下一个 accept 会重建（而不是逐个调用点手工
// 失效——那样迟早漏掉某条变更路径）。
func (dm *DeviceManager) IPWhitelistMatcher(deviceID string) *ipMatcher {
	if deviceID == "" {
		return nil
	}
	gen := dm.store.DevicesVersion()

	dm.whitelistMu.RLock()
	if dm.whitelistGen == gen {
		if matcher, ok := dm.whitelistCache[deviceID]; ok {
			dm.whitelistMu.RUnlock()
			dm.whitelistHits.Add(1)
			return matcher
		}
	}
	dm.whitelistMu.RUnlock()

	// 冷路径：读设备并编译。期间设备可能又变了，所以只把结果写进与 gen
	// 一致的缓存；版本已经前进时直接返回本次编译结果，不做越界回填。
	device := dm.store.GetDeviceByID(deviceID)
	var matcher *ipMatcher
	if device != nil && len(device.IPWhitelist) > 0 {
		matcher = newIPMatcher(device.IPWhitelist)
	}

	dm.whitelistMu.Lock()
	if gen > dm.whitelistGen {
		dm.whitelistCache = make(map[string]*ipMatcher)
		dm.whitelistGen = gen
	}
	if gen == dm.whitelistGen {
		dm.whitelistCache[deviceID] = matcher
	}
	dm.whitelistMu.Unlock()

	dm.whitelistMisses.Add(1)
	return matcher
}

// WhitelistCacheStats 返回白名单 matcher 缓存的命中/未命中次数（观测用）。
func (dm *DeviceManager) WhitelistCacheStats() (hits, misses int64) {
	return dm.whitelistHits.Load(), dm.whitelistMisses.Load()
}

// checkAndRecordSignatureLocked 在 dm.mu 持锁下完成签名重放检查与登记。
// key 使用解码后的签名字节重新编码成规范小写 hex：ed25519 验签不区分 hex
// 大小写，如果用调用方原始字符串做 key，改一个字母大小写就能绕过重放检测。
// 过期时间按「签名允许被接受的最晚时刻」计算（时间戳 + 时间窗），而不是
// 首次见到的时刻，避免时钟超前设备留下额外重放窗口。
func (dm *DeviceManager) checkAndRecordSignatureLocked(scope, subject string, sigBytes []byte, timestamp int64) error {
	now := time.Now().Unix()
	window := int64(reauthTimestampWindow / time.Second)
	expiresAt := common.TimestampUnixSeconds(timestamp) + window + 1
	if expiresAt <= now {
		expiresAt = now + 1
	}
	for key, expiry := range dm.seenReauth {
		if expiry <= now {
			delete(dm.seenReauth, key)
		}
	}
	cacheKey := scope + ":" + subject + ":" + hex.EncodeToString(sigBytes)
	if _, replayed := dm.seenReauth[cacheKey]; replayed {
		return errReauthReplayed
	}
	if len(dm.seenReauth) >= maxSeenReauthEntries {
		return errReplayCacheFull
	}
	dm.seenReauth[cacheKey] = expiresAt
	return nil
}

func (dm *DeviceManager) RegisterNewClient(deviceSignPubkey, deviceDHPubkey, hostname, osName, remoteIP string) (deviceID string, err error) {
	return dm.registerNewClient(deviceSignPubkey, deviceDHPubkey, hostname, osName, remoteIP, "", 0, "", false)
}

// RegisterNewClientVerified 是网络注册入口使用的版本：必须携带 ed25519 签名
// 证明持有 device_pubkey 对应私钥，并绑定 DH 公钥、主机信息与时间戳。
// 没有签名的待审批记录不可被更新/覆盖，审批时下发的设备密钥也就不会落到
// 只观察到公钥的攻击者手里。
func (dm *DeviceManager) RegisterNewClientVerified(deviceSignPubkey, deviceDHPubkey, hostname, osName, remoteIP, clientID string, timestamp int64, signature string) (deviceID string, err error) {
	return dm.registerNewClient(deviceSignPubkey, deviceDHPubkey, hostname, osName, remoteIP, clientID, timestamp, signature, true)
}

func (dm *DeviceManager) registerNewClient(deviceSignPubkey, deviceDHPubkey, hostname, osName, remoteIP, clientID string, timestamp int64, signature string, requireProof bool) (deviceID string, err error) {
	// hex 编码规范化成小写，避免同一公钥用大小写变体生成重复 pending 记录
	// 或绕过重放缓存/去重。
	deviceSignPubkey = strings.ToLower(strings.TrimSpace(deviceSignPubkey))
	deviceDHPubkey = strings.ToLower(strings.TrimSpace(deviceDHPubkey))
	pubKeyBytes, err := hex.DecodeString(deviceSignPubkey)
	if err != nil {
		return "", fmt.Errorf("invalid device_sign_pubkey: %w", err)
	}
	if len(pubKeyBytes) != ed25519.PublicKeySize {
		return "", fmt.Errorf("invalid device_sign_pubkey size: %d", len(pubKeyBytes))
	}
	if err := validateDHPubkeyHex(deviceDHPubkey); err != nil {
		return "", err
	}
	hostname = strings.TrimSpace(hostname)
	osName = strings.TrimSpace(osName)
	if err := validateDeviceTextField(hostname, 255, "hostname"); err != nil {
		return "", err
	}
	if err := validateDeviceTextField(osName, 128, "os"); err != nil {
		return "", err
	}

	var sigBytes []byte
	if requireProof {
		sigBytes, err = hex.DecodeString(signature)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return "", fmt.Errorf("invalid device registration signature")
		}
		if !common.IsTimestampValid(timestamp, reauthTimestampWindow) {
			return "", errRegistrationClockSkew
		}
		if !common.VerifyDeviceRegistration(ed25519.PublicKey(pubKeyBytes), deviceSignPubkey, deviceDHPubkey, hostname, osName, timestamp, sigBytes) {
			return "", fmt.Errorf("device registration signature verification failed")
		}
	}

	dm.mu.Lock()
	defer dm.mu.Unlock()

	if requireProof {
		if authorized := dm.store.GetDeviceBySignPubkey(deviceSignPubkey, deviceStatusAuthorized); authorized != nil {
			return "", fmt.Errorf("device public key is already authorized; use reauth")
		}
		if err := dm.checkAndRecordSignatureLocked("register", deviceSignPubkey, sigBytes, timestamp); err != nil {
			return "", err
		}
	}

	if existing := dm.store.GetDeviceBySignPubkey(deviceSignPubkey, deviceStatusPending); existing != nil {
		if requireProof && clientID != "" && clientID != existing.ID {
			return "", fmt.Errorf("pending device id mismatch")
		}
		dm.store.UpdateDevice(existing.ID, func(device *DeviceState) {
			if hostname != "" {
				if device.Name == "" || device.Name == device.Hostname {
					device.Name = hostname
				}
				device.Hostname = hostname
			}
			if osName != "" {
				device.OS = osName
			}
			if deviceDHPubkey != "" {
				device.DeviceDHPubkey = deviceDHPubkey
			}
		})
		return existing.ID, nil
	}

	if dm.store.CountDevicesByStatus(deviceStatusPending) >= maxPendingDevices {
		return "", fmt.Errorf("too many pending devices, approve or deny existing requests first")
	}

	deviceID = "client-" + uuid.NewString()[:16]
	device := &DeviceState{
		ID:               deviceID,
		Name:             hostname,
		DeviceSignPubkey: deviceSignPubkey,
		DeviceDHPubkey:   deviceDHPubkey,
		Hostname:         hostname,
		OS:               osName,
		Status:           deviceStatusPending,
		IPWhitelist:      []string{},
		FirstSeen:        time.Now(),
	}

	dm.store.AddDevice(device)
	slog.Info("new device pending approval", "device_id", deviceID, "hostname", hostname, "ip", remoteIP)
	return deviceID, nil
}

// SweepExpiredPending 删除超过 TTL 的待审批设备，并关掉它们的 pending 连接，
// 返回清理条数。删除走 store.RemoveDevice（同步落盘），失败时把连接放回去、
// 记录保留，下次心跳再试——绝不出现「内存里没了、磁盘上还在」。
//
// FirstSeen 为零的老记录不自动删：不知道它多老，删掉等于凭空丢掉一条管理员
// 可能还在处理的申请。这类记录条数由历史状态文件决定，不会增长。
func (dm *DeviceManager) SweepExpiredPending(now time.Time) int {
	dm.mu.Lock()

	var expired []string
	for _, device := range dm.store.GetAllDevices() {
		if device.Status != deviceStatusPending || device.FirstSeen.IsZero() {
			continue
		}
		if now.Sub(device.FirstSeen) >= pendingDeviceTTL {
			expired = append(expired, device.ID)
		}
	}

	var toClose []*Client
	removed := 0
	for _, deviceID := range expired {
		info := dm.pendingConns[deviceID]
		delete(dm.pendingConns, deviceID)
		ok, err := dm.store.RemoveDevice(deviceID)
		if err != nil || !ok {
			if info != nil {
				dm.pendingConns[deviceID] = info
			}
			if err != nil {
				slog.Error("failed to remove expired pending device",
					"device_id", deviceID, "error", err)
			}
			continue
		}
		removed++
		if info != nil && info.Client != nil {
			toClose = append(toClose, info.Client)
		}
	}
	dm.mu.Unlock()

	for _, client := range toClose {
		closeClientConn(client)
	}
	if removed > 0 {
		slog.Info("expired pending devices removed", "count", removed, "ttl", pendingDeviceTTL)
	}
	return removed
}

func (dm *DeviceManager) ReauthClient(clientID, deviceSignPubkey, deviceDHPubkey string, timestamp int64, signature string) (bool, *DeviceState, error) {
	dm.mu.Lock()
	defer dm.mu.Unlock()

	device := dm.store.GetDeviceByID(clientID)
	if device == nil {
		return false, nil, fmt.Errorf("device not found: %s", clientID)
	}
	if !strings.EqualFold(device.DeviceSignPubkey, deviceSignPubkey) {
		return false, nil, fmt.Errorf("public key mismatch")
	}
	if device.Status != deviceStatusAuthorized && device.Status != deviceStatusPending {
		return false, nil, nil
	}

	pubKeyBytes, err := hex.DecodeString(device.DeviceSignPubkey)
	if err != nil {
		return false, nil, fmt.Errorf("invalid stored public key: %w", err)
	}
	if len(pubKeyBytes) != ed25519.PublicKeySize {
		return false, nil, fmt.Errorf("invalid stored public key size: %d", len(pubKeyBytes))
	}
	sigBytes, err := hex.DecodeString(signature)
	if err != nil {
		return false, nil, fmt.Errorf("%w: invalid signature format", errReauthInvalidSignature)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return false, nil, fmt.Errorf("%w: invalid signature size", errReauthInvalidSignature)
	}
	if !common.VerifyTimestamp(ed25519.PublicKey(pubKeyBytes), clientID, timestamp, sigBytes) {
		return false, nil, errReauthInvalidSignature
	}

	// 时间窗必须在验签之后判定：只有签名有效时，「超窗」才能确定是设备时钟
	// 漂移；签名无效的报文仍走原来的失败路径。返回 typed error，由 handler
	// 按协议版本分流，绝不降级成新注册。
	if !common.IsTimestampValid(timestamp, reauthTimestampWindow) {
		delta := time.Since(time.Unix(common.TimestampUnixSeconds(timestamp), 0))
		return false, nil, &errReauthClockSkew{delta: delta}
	}

	// 签名只覆盖 client_id:timestamp，所以 payload 里的 DH 公钥是未签名数据。
	// 它必须在动任何状态之前与审批时绑定的值核对：通过则本次 register_ok
	// 仍然按记录里的公钥封装，拒绝则连重放缓存都不写——被拒报文不该烧掉
	// 签名，否则合法设备重试会收到 replayed 而不是 mismatch。
	if err := verifyDeviceDHPubkey(device.DeviceDHPubkey, deviceDHPubkey); err != nil {
		return false, nil, err
	}

	if err := dm.checkAndRecordSignatureLocked("reauth", clientID, sigBytes, timestamp); err != nil {
		return false, nil, err
	}
	if device.Status == deviceStatusPending {
		// pending 记录重新连接：签名已验证，handler 会复用同一记录并把连接
		// 重新挂到 pendingConns，不创建新设备也不需要重新审批。
		return false, device, nil
	}

	return true, device, nil
}

func (dm *DeviceManager) ApproveDevice(deviceID string) (*DeviceState, string, string, error) {
	dm.mu.Lock()
	defer dm.mu.Unlock()

	device := dm.store.GetDeviceByID(deviceID)
	if device == nil {
		return nil, "", "", fmt.Errorf("%w: %s", errDeviceNotFound, deviceID)
	}
	if device.Status != deviceStatusPending {
		return nil, "", "", fmt.Errorf("%w: %s", errDeviceNotPending, deviceID)
	}
	if device.DeviceDHPubkey == "" {
		return nil, "", "", fmt.Errorf("device dh public key is required for encrypted approval")
	}

	encKey, err := common.GenerateEncKey()
	if err != nil {
		return nil, "", "", fmt.Errorf("generate enc_key: %w", err)
	}
	encKeyEncrypted, serverDHPubkey, err := sealEncKeyForDevice(device, encKey)
	if err != nil {
		return nil, "", "", err
	}

	now := time.Now()
	if err := dm.store.UpdateDeviceSync(deviceID, func(d *DeviceState) {
		d.Status = deviceStatusAuthorized
		d.EncKey = hex.EncodeToString(encKey)
		d.EncEnabled = true
		d.ApprovedAt = &now
	}); err != nil {
		return nil, "", "", fmt.Errorf("%w: %v", errDevicePersist, err)
	}
	if err := dm.cryptoMgr.SetKey(deviceID, encKey); err != nil {
		return nil, "", "", err
	}

	return dm.store.GetDeviceByID(deviceID), encKeyEncrypted, serverDHPubkey, nil
}

func (dm *DeviceManager) DenyDevice(deviceID string) error {
	info, err := dm.DenyDeviceDetach(deviceID)
	if err != nil {
		return err
	}
	if info != nil {
		closeClientConn(info.Client)
	}
	return nil
}

// DenyDeviceDetach 完成拒绝的状态转换与同步落盘，但不关闭 pending 连接：
// 调用方落盘成功后才发送 register_fail 并关连接，避免先关连接后发现设备
// 已被并发审批或落盘失败的竞态。
func (dm *DeviceManager) DenyDeviceDetach(deviceID string) (*PendingConn, error) {
	dm.mu.Lock()
	device := dm.store.GetDeviceByID(deviceID)
	if device == nil {
		dm.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", errDeviceNotFound, deviceID)
	}
	if device.Status != deviceStatusPending {
		dm.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", errDeviceNotPending, deviceID)
	}
	info := dm.pendingConns[deviceID]
	delete(dm.pendingConns, deviceID)
	removed, err := dm.store.RemoveDevice(deviceID)
	if err != nil {
		// 落盘失败：设备还在，pending 连接也要放回去。
		if info != nil {
			dm.pendingConns[deviceID] = info
		}
		dm.mu.Unlock()
		return nil, err
	}
	if !removed {
		if info != nil {
			dm.pendingConns[deviceID] = info
		}
		dm.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", errDeviceNotFound, deviceID)
	}
	dm.mu.Unlock()

	dm.cryptoMgr.RemoveKey(deviceID)
	return info, nil
}

// CompleteDeviceRemoval 在状态层已经原子删除设备（含隧道定义）之后清理
// 运行时资源：pending 连接与加密上下文。返回被摘下的 pending 连接供调用方关闭。
func (dm *DeviceManager) CompleteDeviceRemoval(deviceID string) *PendingConn {
	dm.mu.Lock()
	info := dm.pendingConns[deviceID]
	delete(dm.pendingConns, deviceID)
	dm.mu.Unlock()
	dm.cryptoMgr.RemoveKey(deviceID)
	return info
}

// DetachClientRuntime 删除设备时清理运行时连接但不再重复写盘（状态层已经
// 原子删除设备与隧道定义）。
func (dm *DeviceManager) DetachClientRuntime(deviceID string) {
	dm.CompleteDeviceRemoval(deviceID)
}

func (dm *DeviceManager) DeleteDevice(deviceID string) error {
	dm.mu.Lock()
	info := dm.pendingConns[deviceID]
	delete(dm.pendingConns, deviceID)
	removed, err := dm.store.RemoveDevice(deviceID)
	if err != nil {
		if info != nil {
			dm.pendingConns[deviceID] = info
		}
		dm.mu.Unlock()
		return err
	}
	if !removed {
		dm.mu.Unlock()
		return fmt.Errorf("%w: %s", errDeviceNotFound, deviceID)
	}
	dm.mu.Unlock()

	dm.cryptoMgr.RemoveKey(deviceID)
	if info != nil {
		closeClientConn(info.Client)
	}
	return nil
}

func (dm *DeviceManager) RegenerateEncKey(deviceID string) (*DeviceState, string, string, error) {
	dm.mu.Lock()
	defer dm.mu.Unlock()

	device := dm.store.GetDeviceByID(deviceID)
	if device == nil {
		return nil, "", "", fmt.Errorf("%w: %s", errDeviceNotFound, deviceID)
	}
	if device.Status != deviceStatusAuthorized {
		return nil, "", "", fmt.Errorf("%w: %s", errDeviceNotAuthorized, deviceID)
	}
	if device.DeviceDHPubkey == "" {
		return nil, "", "", fmt.Errorf("device dh public key is required to regenerate an encryption key")
	}

	newEncKey, err := common.GenerateEncKey()
	if err != nil {
		return nil, "", "", fmt.Errorf("generate enc_key: %w", err)
	}

	encKeyEncrypted, serverDHPubkey, err := sealEncKeyForDevice(device, newEncKey)
	if err != nil {
		return nil, "", "", err
	}

	if err := dm.store.UpdateDeviceSync(deviceID, func(d *DeviceState) {
		d.EncKey = hex.EncodeToString(newEncKey)
		d.EncEnabled = true
	}); err != nil {
		return nil, "", "", fmt.Errorf("%w: %v", errDevicePersist, err)
	}
	if err := dm.cryptoMgr.SetKey(deviceID, newEncKey); err != nil {
		return nil, "", "", err
	}

	return dm.store.GetDeviceByID(deviceID), encKeyEncrypted, serverDHPubkey, nil
}

func (dm *DeviceManager) UpdateDeviceConfig(deviceID, name string, encEnabled bool, ipWhitelist []string) (*DeviceState, error) {
	name = strings.TrimSpace(name)
	if err := validateDeviceTextField(name, 255, "name"); err != nil {
		return nil, err
	}
	dm.mu.Lock()
	defer dm.mu.Unlock()

	device := dm.store.GetDeviceByID(deviceID)
	if device == nil {
		return nil, fmt.Errorf("%w: %s", errDeviceNotFound, deviceID)
	}

	var key []byte
	if encEnabled {
		if device.DeviceDHPubkey == "" {
			return nil, fmt.Errorf("device dh public key is required to enable encryption")
		}
		if device.EncKey == "" {
			generated, err := common.GenerateEncKey()
			if err != nil {
				return nil, fmt.Errorf("generate enc_key: %w", err)
			}
			key = generated
		} else {
			stored, err := hex.DecodeString(device.EncKey)
			if err != nil {
				return nil, fmt.Errorf("invalid stored enc_key: %w", err)
			}
			key = stored
		}
		// 先校验密钥能构建 GCM 上下文，再动状态与磁盘。
		if _, err := common.NewCryptoContextFromKey(key); err != nil {
			return nil, err
		}
	}

	if ipWhitelist != nil {
		ipWhitelist = deduplicateIPs(ipWhitelist)
	}
	if err := dm.store.UpdateDeviceSync(deviceID, func(d *DeviceState) {
		if name != "" {
			d.Name = name
		}
		if key != nil {
			d.EncKey = hex.EncodeToString(key)
		}
		d.EncEnabled = encEnabled
		if ipWhitelist != nil {
			d.IPWhitelist = ipWhitelist
		}
	}); err != nil {
		return nil, fmt.Errorf("%w: %v", errDevicePersist, err)
	}
	if encEnabled {
		if err := dm.cryptoMgr.SetKey(deviceID, key); err != nil {
			return nil, err
		}
	} else {
		dm.cryptoMgr.RemoveKey(deviceID)
	}

	return dm.store.GetDeviceByID(deviceID), nil
}

func (dm *DeviceManager) AddPendingConn(deviceID string, client *Client, remoteIP string) {
	dm.mu.Lock()
	var oldClient *Client
	if old, ok := dm.pendingConns[deviceID]; ok && old.Client != client {
		oldClient = old.Client
	}
	dm.pendingConns[deviceID] = &PendingConn{Client: client, RemoteIP: remoteIP}
	dm.mu.Unlock()

	closeClientConn(oldClient)
}

func (dm *DeviceManager) RemovePendingConn(deviceID string) {
	dm.mu.Lock()
	info := dm.pendingConns[deviceID]
	delete(dm.pendingConns, deviceID)
	dm.mu.Unlock()

	if info != nil {
		closeClientConn(info.Client)
	}
}

func (dm *DeviceManager) RemovePendingConnIfMatch(deviceID string, client *Client) {
	dm.mu.Lock()
	info := dm.pendingConns[deviceID]
	if info == nil || info.Client != client {
		dm.mu.Unlock()
		return
	}
	delete(dm.pendingConns, deviceID)
	dm.mu.Unlock()

	closeClientConn(info.Client)
}

func (dm *DeviceManager) DetachPendingConnIfMatch(deviceID string, client *Client) {
	dm.mu.Lock()
	info := dm.pendingConns[deviceID]
	if info != nil && info.Client == client {
		delete(dm.pendingConns, deviceID)
	}
	dm.mu.Unlock()
}

func (dm *DeviceManager) CloseAllPendingConns() {
	dm.mu.Lock()
	clients := make([]*Client, 0, len(dm.pendingConns))
	for _, info := range dm.pendingConns {
		if info.Client != nil {
			clients = append(clients, info.Client)
		}
	}
	dm.pendingConns = make(map[string]*PendingConn)
	dm.mu.Unlock()

	for _, client := range clients {
		closeClientConn(client)
	}
}

func closeClientConn(client *Client) {
	if client == nil {
		return
	}
	client.StopWriter()
	if client.Conn != nil {
		_ = client.Conn.Close()
	}
}

func (dm *DeviceManager) GetPendingConn(deviceID string) (*PendingConn, bool) {
	dm.mu.RLock()
	defer dm.mu.RUnlock()
	info, ok := dm.pendingConns[deviceID]
	return info, ok
}
