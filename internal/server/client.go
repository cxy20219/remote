package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"goremote/internal/common"
)

type DeviceQuerier interface {
	GetDeviceByID(id string) *DeviceState
}

type Client struct {
	ClientID string
	Hostname string
	OS       string
	Conn     *websocket.Conn
	// RemoteAddr 是带端口的原始地址（日志与调试用）；RemoteIP 是升级时按
	// trusted-proxies 规则解析出的裸 IP，审计必须用它——否则同一来源每次端口
	// 不同，反代后面还会记成代理地址。
	RemoteAddr string
	RemoteIP   string
	RegTime    time.Time
	LastPing   time.Time

	// lastPingMu 只保护 LastPing 字段：数据面每帧刷新读超时/心跳时间不该抢
	// ClientManager 的全局写锁；字段保留给现有测试/快照直接读取。
	lastPingMu sync.Mutex

	// encEnabled mirrors DeviceState.EncEnabled for the current connection so
	// the tunnel data path never has to hit the state store.
	encEnabled atomic.Bool
	// cryptoCtx 缓存当前连接的加密上下文，热路径不取 CryptoManager 锁。
	cryptoCtx      atomic.Pointer[common.CryptoContext]
	registerOKSent atomic.Bool
	// registerOKWritten 只在 register_ok 真正写成功之后置位：隧道重放必须
	// 严格晚于它，否则 agent 会把 tunnel_open 当未知消息丢掉。
	registerOKWritten atomic.Bool
	// registerOKDone 在「写成功」或「写失败」时关闭：审批接口与 pendingLoop
	// 竞争发送权时，输家可等待赢家结果，不会在赢家写入前误判为未发送。
	registerOKChOnce    sync.Once
	registerOKCh        chan struct{}
	registerOKCloseOnce sync.Once
	// tunnelRestoreScheduled 保证一个连接只调度一次定义重放（审批接口与
	// pending 循环可能同时到达 register_ok 成功的时刻）。
	tunnelRestoreScheduled atomic.Bool
	writeMu                sync.Mutex

	// protoVersion 是本连接协商到的协议版本，来自 WS 升级请求的 ?proto=2。
	// 老 agent 不声明 → 按 v1 行为处理。
	protoVersion int
	// agentVersion / agentCommit 来自握手参数 ?ver= / ?commit=，已清洗过；
	// 老 agent 不带 → 空。它们只在注册成功后落进设备记录（见 recordAgentBuild），
	// 不参与任何行为门控：版本串只是元数据，proto/caps 才是能力位。
	agentVersion string
	agentCommit  string
	// caps 是 agent 在握手时声明的能力位（?caps=a,b），本阶段还没有任何
	// 按 cap 门控的可选字段，先存下来供排障与后续能力使用。
	caps []string
	// aadEnabled 表示升级时协商了 v2 帧 AAD（proto=2 且服务端开关打开）。
	// 建连后不再变化。
	aadEnabled bool
	// seqEnabled 表示双方都声明了 seqv3 能力且启用 AAD：数据帧使用 v3
	// （方向+单调序号进 AAD）。建连后不再变化。
	seqEnabled bool
	// inSeq 是已接受的最新入站 v3 帧序号（单读循环访问，原子仅作保险）。
	inSeq atomic.Uint64
	// outSeq 是下一条出站 v3 帧序号，只在 writeMu/seqMu 内递增，保证序号
	// 顺序与实际 WS 写出顺序严格一致。
	outSeq uint64

	// 生产连接（handleConn 创建）启用独立写协程：控制消息走优先通道并带结果
	// 同步返回，隧道数据帧先在有界队列排队，由单 writer 串行写出。慢网络写
	// 不再让多个外部连接 goroutine 排队等 writeMu；编码/序号在 seqMu 内按
	// 入队顺序完成，写出顺序与序号严格一致。
	seqMu          sync.Mutex
	writerOn       atomic.Bool
	writerOnce     sync.Once
	stopWriterOnce sync.Once
	writerStop     chan struct{}
	ctrlCh         chan outboundFrame
	dataCh         chan []byte
	spaceCh        chan struct{}
	pendingBytes   atomic.Int64
	writerWG       sync.WaitGroup

	// disconnectReason 由主动关闭方先写（心跳超时 / 服务端关闭）；写不进去说明
	// 是读循环自己先结束的，由 readLoop 按读错误分类。只有 disconnectReason()
	// 的读取者会看到它。
	disconnectReason atomic.Value // string
	// shutdownRecorded 表示 Stop 已经为这条连接记过 server_shutdown：readLoop 的
	// defer 随后会看到连接被关闭（RemoveIfMatch 仍可能成功），必须跳过第二次记录，
	// 否则每次发版 24h 断连次数都会 +2。
	shutdownRecorded atomic.Bool
}

// markShutdownRecorded 标记 Stop 已经记过 server_shutdown。
func (c *Client) markShutdownRecorded() { c.shutdownRecorded.Store(true) }

// shutdownAlreadyRecorded 返回 Stop 是否已经替这条连接记过断开。
func (c *Client) shutdownAlreadyRecorded() bool { return c.shutdownRecorded.Load() }

// markDisconnectReason 记录主动关闭本连接的原因；先写者优先。
func (c *Client) markDisconnectReason(reason string) {
	if c.disconnectReason.Load() != nil {
		return
	}
	c.disconnectReason.CompareAndSwap(nil, reason)
}

// disconnectReasonValue 返回主动关闭原因；空表示由读循环自行结束。
func (c *Client) disconnectReasonValue() string {
	if reason, ok := c.disconnectReason.Load().(string); ok {
		return reason
	}
	return ""
}

// Proto 返回本连接的协议版本；未声明时按 v1 处理。
func (c *Client) Proto() int {
	if c.protoVersion < 1 {
		return 1
	}
	return c.protoVersion
}

// AADEnabled 返回本连接是否协商了 v2 帧 AAD。
func (c *Client) AADEnabled() bool {
	return c != nil && c.aadEnabled
}

// SeqEnabled 返回本连接是否使用带方向/序号的 v3 数据帧。
func (c *Client) SeqEnabled() bool {
	return c != nil && c.seqEnabled
}

// InboundSeq 返回已接受的最新入站 v3 帧序号。
func (c *Client) InboundSeq() uint64 {
	if c == nil {
		return 0
	}
	return c.inSeq.Load()
}

// SetInboundSeq 记录已通过 GCM 认证的最新入站 v3 帧序号。
func (c *Client) SetInboundSeq(seq uint64) {
	if c != nil {
		c.inSeq.Store(seq)
	}
}

// parseClientProto 解析 WS 升级请求里的 proto 协商位。服务端当前支持 v1
// （无声明）与 v2；声明更高的版本时协商到 2。非法值按 v1 处理。
func parseClientProto(raw string) int {
	version, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || version < 2 {
		return 1
	}
	return 2
}

// ClientInfo is an immutable snapshot exposed by the admin API.
type ClientInfo struct {
	ClientID   string    `json:"client_id"`
	Hostname   string    `json:"hostname"`
	OS         string    `json:"os"`
	RemoteAddr string    `json:"remote_addr"`
	RegTime    time.Time `json:"reg_time"`
	LastPing   time.Time `json:"last_ping"`
	Online     bool      `json:"online"`
}

func (c *Client) touchLastPing(now time.Time) {
	c.lastPingMu.Lock()
	c.LastPing = now
	c.lastPingMu.Unlock()
}

func (c *Client) setLastPing(now time.Time) {
	c.lastPingMu.Lock()
	c.LastPing = now
	c.lastPingMu.Unlock()
}

func (c *Client) lastPingTime() time.Time {
	c.lastPingMu.Lock()
	defer c.lastPingMu.Unlock()
	return c.LastPing
}

func (c *Client) SetEncryptionEnabled(enabled bool) {
	c.encEnabled.Store(enabled)
	if !enabled {
		c.cryptoCtx.Store(nil)
	}
}

// SetEncryptionContext 原子更新加密开关与连接级加密上下文缓存。
func (c *Client) SetEncryptionContext(enabled bool, ctx *common.CryptoContext) {
	c.encEnabled.Store(enabled)
	if !enabled {
		ctx = nil
	}
	c.cryptoCtx.Store(ctx)
}

func (c *Client) cryptoContext() *common.CryptoContext {
	if c == nil {
		return nil
	}
	return c.cryptoCtx.Load()
}

func (c *Client) EncryptionEnabled() bool {
	return c.encEnabled.Load()
}

// markRegisterOKSent ensures that only one of the approval handler and the
// pending-loop transition sends register_ok to a given connection.
func (c *Client) markRegisterOKSent() bool {
	return c.registerOKSent.CompareAndSwap(false, true)
}

func (c *Client) registerOKDoneCh() chan struct{} {
	c.registerOKChOnce.Do(func() {
		c.registerOKCh = make(chan struct{})
	})
	return c.registerOKCh
}

func (c *Client) signalRegisterOKDone() {
	c.registerOKCloseOnce.Do(func() {
		close(c.registerOKDoneCh())
	})
}

func (c *Client) waitRegisterOKDone(timeout time.Duration) bool {
	select {
	case <-c.registerOKDoneCh():
		return true
	case <-time.After(timeout):
		return false
	}
}

// markRegisterOKWritten 记录 register_ok 已成功写入连接。
func (c *Client) markRegisterOKWritten() {
	c.registerOKWritten.Store(true)
	c.signalRegisterOKDone()
}

// markRegisterOKFailed 在写失败时释放发送权，允许重试（连接会被关闭触发重连）。
func (c *Client) markRegisterOKFailed() {
	c.registerOKSent.Store(false)
	c.signalRegisterOKDone()
}

// writeMessageLocked 要求调用方已持有 writeMu。
func (c *Client) writeMessageLocked(messageType int, data []byte) error {
	if c.Conn == nil {
		return fmt.Errorf("client connection is nil")
	}
	c.Conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	defer c.Conn.SetWriteDeadline(time.Time{})
	return c.Conn.WriteMessage(messageType, data)
}

// markTunnelRestoreScheduled 保证每个连接只调度一次 tunnel 定义重放。
func (c *Client) markTunnelRestoreScheduled() bool {
	return c.tunnelRestoreScheduled.CompareAndSwap(false, true)
}

type ClientManager struct {
	mu      sync.RWMutex
	clients map[string]*Client
	store   DeviceQuerier
}

func NewClientManager() *ClientManager {
	return &ClientManager{
		clients: make(map[string]*Client),
	}
}

func (m *ClientManager) SetStore(store DeviceQuerier) {
	m.store = store
}

func (m *ClientManager) Add(client *Client) {
	now := time.Now()
	m.mu.Lock()
	var old *Client
	if existing, ok := m.clients[client.ClientID]; ok && existing != client {
		old = existing
	}
	client.RegTime = now
	client.setLastPing(now)
	m.clients[client.ClientID] = client
	m.mu.Unlock()

	if old != nil && old.Conn != nil {
		old.Conn.Close()
	}
}

func (m *ClientManager) Remove(clientID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.clients, clientID)
}

func (m *ClientManager) RemoveAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clients = make(map[string]*Client)
}

func (m *ClientManager) RemoveIfMatch(clientID string, client *Client) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if current, ok := m.clients[clientID]; ok && current == client {
		delete(m.clients, clientID)
		return true
	}
	return false
}

func (m *ClientManager) IsCurrent(clientID string, client *Client) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	current, ok := m.clients[clientID]
	return ok && current == client
}

func (m *ClientManager) Get(clientID string) (*Client, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	client, ok := m.clients[clientID]
	return client, ok
}

// List returns the live client pointers. Callers must not mutate fields that
// are protected by the manager lock; use Snapshot for API responses.
func (m *ClientManager) List() []*Client {
	m.mu.RLock()
	defer m.mu.RUnlock()
	clients := make([]*Client, 0, len(m.clients))
	for _, client := range m.clients {
		clients = append(clients, client)
	}
	return clients
}

func (m *ClientManager) Snapshot() []ClientInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]ClientInfo, 0, len(m.clients))
	for _, client := range m.clients {
		result = append(result, clientInfoLocked(client))
	}
	return result
}

func (m *ClientManager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.clients)
}

func (m *ClientManager) OnlineSet() map[string]struct{} {
	m.mu.RLock()
	defer m.mu.RUnlock()
	set := make(map[string]struct{}, len(m.clients))
	for id := range m.clients {
		set[id] = struct{}{}
	}
	return set
}

func (m *ClientManager) SnapshotByID(clientID string) (ClientInfo, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	client, ok := m.clients[clientID]
	if !ok {
		return ClientInfo{}, false
	}
	return clientInfoLocked(client), true
}

func clientInfoLocked(client *Client) ClientInfo {
	return ClientInfo{
		ClientID:   client.ClientID,
		Hostname:   client.Hostname,
		OS:         client.OS,
		RemoteAddr: client.RemoteAddr,
		RegTime:    client.RegTime,
		LastPing:   client.lastPingTime(),
		Online:     true,
	}
}

func (m *ClientManager) TouchIfMatch(clientID string, client *Client) bool {
	m.mu.RLock()
	current, ok := m.clients[clientID]
	m.mu.RUnlock()
	if !ok || current != client {
		return false
	}
	client.touchLastPing(time.Now())
	return true
}

type outboundFrame struct {
	messageType int
	data        []byte
	result      chan error
}

var errClientWriterClosed = fmt.Errorf("client writer is closed")

const (
	clientCtrlQueueSize = 64
	clientDataQueueSize = 128
	clientDataQueueMax  = 4 << 20
	clientDataQueueWait = 2 * time.Second
)

// StartWriter 启动连接的独立写协程。只应在 handleConn 创建生产连接时调用；
// 测试直接构造的 Client 继续走 writeMu 同步路径。
func (c *Client) StartWriter() {
	if c == nil {
		return
	}
	c.writerOnce.Do(func() {
		c.writerStop = make(chan struct{})
		c.ctrlCh = make(chan outboundFrame, clientCtrlQueueSize)
		c.dataCh = make(chan []byte, clientDataQueueSize)
		c.spaceCh = make(chan struct{}, 1)
		c.writerOn.Store(true)
		c.writerWG.Add(1)
		go c.writeLoop()
	})
}

// StopWriter 停止写协程并唤醒等待者；幂等。底层连接由调用方关闭。
func (c *Client) StopWriter() {
	if c == nil || !c.writerOn.Load() {
		return
	}
	c.stopWriterOnce.Do(func() {
		if c.writerStop != nil {
			close(c.writerStop)
		}
	})
}

func (c *Client) signalWriterSpace() {
	select {
	case c.spaceCh <- struct{}{}:
	default:
	}
}

func (c *Client) writerClosed() bool {
	if !c.writerOn.Load() {
		return false
	}
	select {
	case <-c.writerStop:
		return true
	default:
		return false
	}
}

func (c *Client) writeLoop() {
	defer c.writerWG.Done()
	for {
		select {
		case <-c.writerStop:
			return
		case ctrl := <-c.ctrlCh:
			if !c.writeQueuedFrame(ctrl.messageType, ctrl.data, ctrl.result) {
				return
			}
			continue
		default:
		}
		select {
		case <-c.writerStop:
			return
		case ctrl := <-c.ctrlCh:
			if !c.writeQueuedFrame(ctrl.messageType, ctrl.data, ctrl.result) {
				return
			}
		case frame := <-c.dataCh:
			c.pendingBytes.Add(-int64(len(frame)))
			c.signalWriterSpace()
			if !c.writeQueuedFrame(websocket.BinaryMessage, frame, nil) {
				return
			}
		}
	}
}

func (c *Client) writeQueuedFrame(messageType int, data []byte, result chan error) bool {
	if c.Conn == nil {
		if result != nil {
			result <- fmt.Errorf("client connection is nil")
		}
		c.StopWriter()
		return false
	}
	_ = c.Conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	err := c.Conn.WriteMessage(messageType, data)
	_ = c.Conn.SetWriteDeadline(time.Time{})
	if result != nil {
		result <- err
	}
	if err != nil {
		// 写失败即关闭底连接并停止 writer：等待/后续调用方通过 writerStop 唤醒。
		_ = c.Conn.Close()
		c.StopWriter()
		return false
	}
	return true
}

func (c *Client) enqueueControl(messageType int, data []byte) error {
	if !c.writerOn.Load() {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		return c.writeMessageLocked(messageType, data)
	}
	if c.writerClosed() {
		return errClientWriterClosed
	}
	result := make(chan error, 1)
	frame := outboundFrame{messageType: messageType, data: data, result: result}
	select {
	case <-c.writerStop:
		return errClientWriterClosed
	case c.ctrlCh <- frame:
	}
	select {
	case err := <-result:
		return err
	case <-c.writerStop:
		select {
		case err := <-result:
			return err
		default:
			return errClientWriterClosed
		}
	}
}

func (c *Client) enqueueTunnelFrame(frame []byte) error {
	if !c.writerOn.Load() {
		return c.writeMessageLocked(websocket.BinaryMessage, frame)
	}
	if c.writerClosed() {
		return errClientWriterClosed
	}
	if c.tryEnqueueTunnelFrame(frame) {
		return nil
	}
	timer := time.NewTimer(clientDataQueueWait)
	defer timer.Stop()
	for {
		select {
		case <-c.writerStop:
			return errClientWriterClosed
		case <-c.spaceCh:
			if c.tryEnqueueTunnelFrame(frame) {
				return nil
			}
		case <-timer.C:
			return fmt.Errorf("client send queue is full")
		}
	}
}

func (c *Client) tryEnqueueTunnelFrame(frame []byte) bool {
	size := int64(len(frame))
	if c.pendingBytes.Load()+size > clientDataQueueMax && c.pendingBytes.Load() > 0 {
		return false
	}
	select {
	case <-c.writerStop:
		return false
	case c.dataCh <- frame:
		c.pendingBytes.Add(size)
		return true
	default:
		return false
	}
}

func (c *Client) WriteJSON(v interface{}) error {
	if c.writerOn.Load() {
		if c.Conn == nil {
			return fmt.Errorf("client connection is nil")
		}
		data, err := json.Marshal(v)
		if err != nil {
			return err
		}
		// 与 gorilla WriteJSON（json.Encoder.Encode）保持同样的尾随换行。
		data = append(data, '\n')
		return c.enqueueControl(websocket.TextMessage, data)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.Conn == nil {
		return fmt.Errorf("client connection is nil")
	}

	c.Conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	defer c.Conn.SetWriteDeadline(time.Time{})
	return c.Conn.WriteJSON(v)
}

func (c *Client) WriteMessage(messageType int, data []byte) error {
	if c.writerOn.Load() {
		// 入队后调用方可能复用 data；控制帧很小，拷贝一次换所有权安全。
		return c.enqueueControl(messageType, append([]byte(nil), data...))
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeMessageLocked(messageType, data)
}
