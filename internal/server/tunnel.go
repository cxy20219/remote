package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"goremote/internal/common"
)

const (
	TunnelExposurePublic      = "public"
	TunnelExposureServerLocal = "server_local"

	// 派生状态：不落盘，按定义 + 当前连接计算。
	TunnelStatusWaitingDevice = "waiting_device" // 定义在，设备不在线
	TunnelStatusActive        = "active"         // 已绑定且 tunnel_open 已写入当前连接
	TunnelStatusPortConflict  = "port_conflict"  // bind 失败（EADDRINUSE/EACCES）
	TunnelStatusOutOfRange    = "out_of_range"   // public_port 不在当前端口段
	TunnelStatusApplyFailed   = "apply_failed"   // bind 成功但 tunnel_open 写失败等

	TunnelBindAll         = "0.0.0.0"
	TunnelBindServerLocal = "127.0.0.1"

	externalConnQueueSize  = 32
	externalQueueWaitLimit = 2 * time.Second
	// 单连接队列总字节预算：按槽数限制时 32 槽 × 256KB 帧可放大到 8MB/连接。
	externalConnQueueMaxBytes = 1 << 20

	// tunnelRateSampleInterval 是速率采样周期。API 的 rx_rate/tx_rate 是最近
	// 一个周期内的字节数，与 B/s 数值等价。
	tunnelRateSampleInterval = time.Second
	externalWriteTimeout     = 30 * time.Second

	// 公网侧并发连接硬上限：超限直接关闭新连接，不排队——扫描器不该拿到
	// 「等一会儿就能连上」的保证，也不该让每个试探连接都占住一份读缓冲。
	maxExternalConnsPerTunnel = 64
	maxExternalConnsTotal     = 1024

	// 公网读缓冲。转发帧本身是变长的（读多少发多少），缓冲大小不影响帧
	// 边界语义；32KB 让单连接常驻从 256KB 降到 32KB，1024 并发约 32MB。
	externalConnBufSize = 32 * 1024

	// 公网连接的空闲读超时默认值；可用 --external-idle-timeout 覆盖。
	// 15 分钟对扫描器太宽容：一条不发数据的连接能白占端口与缓冲。
	defaultExternalIdleTimeout = 10 * time.Minute
)

var (
	errTunnelNotFound = errors.New("tunnel not found")
	errTunnelOffline  = errors.New("tunnel device is offline")
	errTunnelPersist  = errors.New("tunnel definitions could not be persisted")

	// 公网连接数上限。超限直接关闭，不排队也不能挤掉已有连接。
	errExternalConnPerTunnelLimit = errors.New("per-tunnel external connection limit reached")
	errExternalConnGlobalLimit    = errors.New("global external connection limit reached")
)

// defaultPortConflictRetryDelays 是自动重试的默认退避序列：先覆盖「旧进程
// 端口还没退干净」的瞬态冲突（1s/3s/9s），再拉长到分钟级周期探测。序列用完后
// 按最后一个间隔重复，直到重试窗口到期。端口本身永远不换。
var defaultPortConflictRetryDelays = []time.Duration{time.Second, 3 * time.Second, 9 * time.Second, 30 * time.Second, 60 * time.Second}

// defaultPortConflictRetryWindow 是自动重试的默认总时长上限：到期后停在
// port_conflict，打一条明确的 WARN，由管理员在面板上手动重试（人工重试会
// 重新给一个完整窗口）。
const defaultPortConflictRetryWindow = 10 * time.Minute

// tunnelOpenHook 只给测试用：apply 已经 bind、还没写 tunnel_open 时被调用
// （此时不持有 tm.mu），用来把“写前再校验”的窗口停下来。生产路径为 nil。
var tunnelOpenHook func(tunnelID string)

var bufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, externalConnBufSize)
		return &b
	},
}

// Tunnel 隧道信息：定义字段可持久化，运行时字段（Client/listener/status）
// 只存在于内存。BindAddr 由 exposure 派生，不落盘。
type Tunnel struct {
	TunnelID   string    `json:"tunnel_id"`
	ClientID   string    `json:"client_id"`
	Client     *Client   `json:"-"` // WebSocket 连接 (not serialized)
	Protocol   string    `json:"protocol"`
	PublicPort int       `json:"public_port"`
	Exposure   string    `json:"exposure"`
	BindAddr   string    `json:"bind_addr"`
	LocalAddr  string    `json:"local_addr"`
	LocalPort  int       `json:"local_port"`
	CreatedAt  time.Time `json:"created_at"`

	// Status/LastError 是派生值，不落盘也不参与 dirty。
	Status    string `json:"status"`
	LastError string `json:"last_error,omitempty"`

	// LastDisconnectAt 来自持久化定义（见 TunnelState），随 TunnelView 直接透出
	// 给面板。隧道从没断开过时为空，面板就不显示「上次」。
	LastDisconnectAt *time.Time `json:"last_disconnect_at,omitempty"`

	// applying/retrying 防同一条定义被并发 apply / 重复排重试链（tm.mu 保护）。
	// applySeq 标识“当前这一次 apply”：旧连接迟到的失败分支只能清理自己
	// 那一次，不能关掉新一次 apply 已经建好的 listener。
	applying bool
	retrying bool
	applySeq uint64

	// stats 是运行时统计（不落盘、不进 state schema）：累计字节与每秒速率。
	// 存指针是为了让 Tunnel 仍可按值快照；数据面只碰 atomic，不取 tm.mu。
	stats *tunnelStats
}

// tunnelStats 是隧道的运行时统计。rx = 外部连接 -> 目标，tx = 目标 -> 外部。
// 字节数由数据面 atomic 累加；lastRX/lastTX 只由速率采样协程读写。
type tunnelStats struct {
	rxBytes atomic.Uint64
	txBytes atomic.Uint64
	rxRate  atomic.Uint64
	txRate  atomic.Uint64

	lastRX uint64
	lastTX uint64

	// history 是 1h/24h 流量历史（内存态，重启归零）。自带锁，读曲线不取 tm.mu。
	history *trafficHistory
}

func newTunnelStats() *tunnelStats {
	return &tunnelStats{history: newTrafficHistory()}
}

func (s *tunnelStats) addRX(n uint64) {
	if s != nil {
		s.rxBytes.Add(n)
	}
}

func (s *tunnelStats) addTX(n uint64) {
	if s != nil {
		s.txBytes.Add(n)
	}
}

// sample 用累计差算本周期速率；无流量时自然归零。差值同时折进流量历史。
func (s *tunnelStats) sample(now time.Time) {
	if s == nil {
		return
	}
	rx := s.rxBytes.Load()
	tx := s.txBytes.Load()
	rxDelta := rx - s.lastRX
	txDelta := tx - s.lastTX
	s.rxRate.Store(rxDelta)
	s.txRate.Store(txDelta)
	s.lastRX = rx
	s.lastTX = tx
	if s.history != nil {
		s.history.record(now, rxDelta, txDelta)
	}
}

func (s *tunnelStats) snapshot() (rxBytes, txBytes, rxRate, txRate uint64) {
	if s == nil {
		return 0, 0, 0, 0
	}
	return s.rxBytes.Load(), s.txBytes.Load(), s.rxRate.Load(), s.txRate.Load()
}

// statsSnapshot 返回统计快照；测试里直接构造的 Tunnel 没有 stats，返回 0。
func (t *Tunnel) statsSnapshot() (rxBytes, txBytes, rxRate, txRate uint64) {
	if t == nil {
		return 0, 0, 0, 0
	}
	return t.stats.snapshot()
}

// TunnelRateView 是 2 秒速率轮询专用的轻量视图：状态列只依赖这几个字段。
type TunnelRateView struct {
	TunnelID         string     `json:"tunnel_id"`
	Status           string     `json:"status"`
	LastError        string     `json:"last_error,omitempty"`
	RXRate           uint64     `json:"rx_rate"`
	TXRate           uint64     `json:"tx_rate"`
	LastDisconnectAt *time.Time `json:"last_disconnect_at,omitempty"`
}

// ListTunnelRates 返回所有隧道的轻量状态/速率，供前端 2 秒轮询，避免反复
// 序列化完整定义/累计字节等大字段。
func (tm *TunnelManager) ListTunnelRates() []TunnelRateView {
	tm.mu.RLock()
	out := make([]TunnelRateView, 0, len(tm.tunnels))
	for _, tunnel := range tm.tunnels {
		_, _, rxRate, txRate := tunnel.statsSnapshot()
		out = append(out, TunnelRateView{
			TunnelID:         tunnel.TunnelID,
			Status:           tunnel.Status,
			LastError:        tunnel.LastError,
			RXRate:           rxRate,
			TXRate:           txRate,
			LastDisconnectAt: tunnel.LastDisconnectAt,
		})
	}
	tm.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].TunnelID < out[j].TunnelID })
	return out
}

// TunnelView 是隧道的 API 视图：在定义字段上附加运行时统计。Tunnel 里存的是
// 统计指针，按值复制不会复制 atomic。
type TunnelView struct {
	Tunnel
	RXBytes uint64 `json:"rx_bytes"`
	TXBytes uint64 `json:"tx_bytes"`
	RXRate  uint64 `json:"rx_rate"`
	TXRate  uint64 `json:"tx_rate"`
}

func newTunnelView(tunnel Tunnel) TunnelView {
	rxBytes, txBytes, rxRate, txRate := tunnel.statsSnapshot()
	return TunnelView{
		Tunnel:  tunnel,
		RXBytes: rxBytes,
		TXBytes: txBytes,
		RXRate:  rxRate,
		TXRate:  txRate,
	}
}

// lessTunnelOrder 定义重放/落盘的稳定顺序：创建时间优先，相同时间用
// tunnel_id 兜底，保证重启前后顺序一致。
func lessTunnelOrder(aCreated time.Time, aID string, bCreated time.Time, bID string) bool {
	if aCreated.Equal(bCreated) {
		return aID < bID
	}
	return aCreated.Before(bCreated)
}

// definition 返回可持久化的定义视图。
func (t *Tunnel) definition() TunnelState {
	return TunnelState{
		TunnelID:   t.TunnelID,
		ClientID:   t.ClientID,
		Protocol:   t.Protocol,
		LocalAddr:  t.LocalAddr,
		LocalPort:  t.LocalPort,
		PublicPort: t.PublicPort,
		Exposure:   t.Exposure,
		CreatedAt:  t.CreatedAt,

		LastDisconnectAt: t.LastDisconnectAt,
	}
}

func tunnelFromDefinition(def TunnelState) *Tunnel {
	exposure, bindAddr, err := normalizeTunnelExposure(def.Exposure)
	if err != nil {
		exposure, bindAddr = def.Exposure, TunnelBindAll
	}
	return &Tunnel{
		TunnelID:   def.TunnelID,
		ClientID:   def.ClientID,
		Protocol:   def.Protocol,
		PublicPort: def.PublicPort,
		Exposure:   exposure,
		BindAddr:   bindAddr,
		LocalAddr:  def.LocalAddr,
		LocalPort:  def.LocalPort,
		CreatedAt:  def.CreatedAt,
		Status:     TunnelStatusWaitingDevice,
		stats:      newTunnelStats(),

		LastDisconnectAt: def.LastDisconnectAt,
	}
}

type extChunk struct {
	data []byte
	eof  bool
}

// ExternalConn tracks one public-side TCP connection. A dedicated writer
// goroutine drains the queue so transient slow writes do not stall the shared
// WebSocket receive loop; sustained backpressure is bounded by queue wait.
type ExternalConn struct {
	ConnID   string
	TunnelID string
	Conn     net.Conn

	queue        chan extChunk
	done         chan struct{}
	closeOnce    sync.Once
	pendingBytes atomic.Int64
	spaceCh      chan struct{} // 队列/字节预算释放时唤醒 push 等待者
	// stats 指向所属隧道的运行时统计：写外部连接时累加 tx。
	stats *tunnelStats
}

func newExternalConn(connID, tunnelID string, conn net.Conn) *ExternalConn {
	return &ExternalConn{
		ConnID:   connID,
		TunnelID: tunnelID,
		Conn:     conn,
		queue:    make(chan extChunk, externalConnQueueSize),
		done:     make(chan struct{}),
		spaceCh:  make(chan struct{}, 1),
	}
}

func (ec *ExternalConn) tryPush(chunk extChunk) bool {
	select {
	case <-ec.done:
		return false
	default:
	}
	size := int64(len(chunk.data))
	if ec.pendingBytes.Load()+size > externalConnQueueMaxBytes && ec.pendingBytes.Load() > 0 {
		return false
	}
	select {
	case <-ec.done:
		return false
	case ec.queue <- chunk:
		ec.pendingBytes.Add(size)
		return true
	default:
		return false
	}
}

func (ec *ExternalConn) signalSpace() {
	select {
	case ec.spaceCh <- struct{}{}:
	default:
	}
}

func (ec *ExternalConn) push(chunk extChunk) bool {
	if ec.tryPush(chunk) {
		return true
	}
	// The queue is a burst buffer with a per-connection byte budget. When it
	// fills, apply bounded backpressure to the shared WebSocket for a short
	// time instead of dropping live TCP data.
	timer := time.NewTimer(externalQueueWaitLimit)
	defer timer.Stop()
	for {
		select {
		case <-ec.done:
			return false
		case <-ec.spaceCh:
			if ec.tryPush(chunk) {
				return true
			}
		case <-timer.C:
			return false
		}
	}
}

func (ec *ExternalConn) stop() {
	ec.closeOnce.Do(func() {
		close(ec.done)
		_ = ec.Conn.Close()
	})
}

// TunnelManager 隧道管理器
type TunnelManager struct {
	mu      sync.RWMutex
	tunnels map[string]*Tunnel // tunnelID -> Tunnel

	// tunnelOwner 是数据面的只读索引（tunnelID -> clientID）。所有变更都在
	// tm.mu 下重建后整体替换；数据面只 atomic.Load 这个指针，不取 tm.mu，
	// 所以建删隧道时的落盘 fsync 不会挡住隧道数据转发。
	tunnelOwner atomic.Pointer[map[string]string]

	publicPorts map[int]string // listenPort -> tunnelID

	// extConns 由 extMu 单独保护：数据面 HandleAgentData 只取这把锁。
	// 锁序固定 tm.mu -> extMu，任何路径都不得反向持锁（extMu 内禁止再取
	// tm.mu / clients.mu）。accept 路径允许在 fsync 窗口内晚几毫秒。
	extMu            sync.RWMutex
	extConns         map[string]*ExternalConn // connID -> ExternalConn
	unavailablePorts map[int]struct{}         // 系统占用的端口（惰性检测）
	portStart        int
	portEnd          int
	listeners        map[int]net.Listener // publicPort -> 监听器
	server           *Server
	closed           bool

	// 端口冲突自动重试参数。构造后不再修改；重试协程启动时按值捕获，
	// 所以协程内部不会读这些字段（测试换参数也不会和协程形成数据竞争）。
	retryDelays   []time.Duration
	retryWindow   time.Duration
	retryExitHook func(tunnelID, reason string) // 只给测试用，生产为 nil

	// 速率采样：每秒把累计字节差算成 B/s。Server.Start 启动，CloseAll 停止。
	rateStopCh   chan struct{}
	rateOnce     sync.Once
	rateStopOnce sync.Once
	rateWG       sync.WaitGroup
}

// NewTunnelManager creates a new TunnelManager
func NewTunnelManager(server *Server, portStart, portEnd int) *TunnelManager {
	tm := &TunnelManager{
		tunnels:          make(map[string]*Tunnel),
		publicPorts:      make(map[int]string),
		extConns:         make(map[string]*ExternalConn),
		unavailablePorts: make(map[int]struct{}),
		portStart:        portStart,
		portEnd:          portEnd,
		listeners:        make(map[int]net.Listener),
		server:           server,
		retryDelays:      append([]time.Duration(nil), defaultPortConflictRetryDelays...),
		retryWindow:      defaultPortConflictRetryWindow,
		rateStopCh:       make(chan struct{}),
	}
	tm.rebuildTunnelOwnerLocked()
	return tm
}

func normalizeTunnelExposure(exposure string) (string, string, error) {
	exposure = strings.ToLower(strings.TrimSpace(exposure))
	if exposure == "" {
		exposure = TunnelExposurePublic
	}

	switch exposure {
	case TunnelExposurePublic:
		return TunnelExposurePublic, TunnelBindAll, nil
	case TunnelExposureServerLocal:
		return TunnelExposureServerLocal, TunnelBindServerLocal, nil
	default:
		return "", "", fmt.Errorf("unsupported exposure %q: use public or server_local", exposure)
	}
}

func listenAddrForBind(bindAddr string, port int) string {
	bindAddr = strings.TrimSpace(bindAddr)
	if bindAddr == "" || bindAddr == TunnelBindAll {
		return fmt.Sprintf(":%d", port)
	}
	return net.JoinHostPort(bindAddr, fmt.Sprintf("%d", port))
}

// AllocatePortForExposure 按入口类型分配端口并创建监听器。
func (tm *TunnelManager) AllocatePortForExposure(exposure string) (int, net.Listener, error) {
	_, bindAddr, err := normalizeTunnelExposure(exposure)
	if err != nil {
		return 0, nil, err
	}
	return tm.allocatePortForBind(bindAddr)
}

func (tm *TunnelManager) allocatePortForBind(bindAddr string) (int, net.Listener, error) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	if tm.closed {
		return 0, nil, fmt.Errorf("tunnel manager is shutting down")
	}
	for port := tm.portStart; port <= tm.portEnd; port++ {
		if _, used := tm.publicPorts[port]; used {
			continue
		}
		if _, unavailable := tm.unavailablePorts[port]; unavailable {
			continue
		}
		ln, err := net.Listen("tcp", listenAddrForBind(bindAddr, port))
		if err != nil {
			tm.unavailablePorts[port] = struct{}{}
			slog.Warn("port occupied by system, skipping", "port", port, "bind_addr", bindAddr, "error", err)
			continue
		}
		tm.publicPorts[port] = "" // 标记为已用
		return port, ln, nil
	}
	return 0, nil, fmt.Errorf("no available ports in range %d-%d", tm.portStart, tm.portEnd)
}

// ReleasePort 释放一次「已分配但还没归属任何定义」的端口占位。端口已经被
// 别的定义认领时什么都不做：创建失败的回滚只能撤掉自己那次占位，否则会把
// 并发“改到同一端口”的那条定义刚认领的端口放掉。
func (tm *TunnelManager) ReleasePort(port int) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if owner, used := tm.publicPorts[port]; used && owner != "" {
		slog.Debug("releasePort: port is owned by a tunnel, keeping it",
			"public_port", port, "tunnel_id", owner)
		return
	}
	delete(tm.publicPorts, port)
	delete(tm.unavailablePorts, port)
}

// CreateTunnel 创建隧道
func (tm *TunnelManager) CreateTunnel(tunnelID, clientID string, client *Client, protocol, localAddr string, localPort, publicPort int, exposure string) error {
	normalizedExposure, bindAddr, err := normalizeTunnelExposure(exposure)
	if err != nil {
		return err
	}
	maxTunnels := tm.maxTunnelsPerClient()

	tm.mu.Lock()
	defer tm.mu.Unlock()

	if tm.closed {
		return fmt.Errorf("tunnel manager is shutting down")
	}
	if _, exists := tm.tunnels[tunnelID]; exists {
		return fmt.Errorf("tunnel already exists: %s", tunnelID)
	}
	if maxTunnels > 0 {
		count := 0
		for _, t := range tm.tunnels {
			if t.ClientID == clientID {
				count++
			}
		}
		if count >= maxTunnels {
			return fmt.Errorf("max tunnels per client reached: %d", maxTunnels)
		}
	}
	if existingID, used := tm.publicPorts[publicPort]; used && existingID != "" {
		return fmt.Errorf("public port %d already in use", publicPort)
	}

	tunnel := &Tunnel{
		TunnelID:   tunnelID,
		ClientID:   clientID,
		Client:     client,
		Protocol:   protocol,
		PublicPort: publicPort,
		Exposure:   normalizedExposure,
		BindAddr:   bindAddr,
		LocalAddr:  localAddr,
		LocalPort:  localPort,
		CreatedAt:  time.Now(),
		Status:     TunnelStatusWaitingDevice,
		stats:      newTunnelStats(),
	}
	if publicPort < tm.portStart || publicPort > tm.portEnd {
		tunnel.Status = TunnelStatusOutOfRange
		tunnel.LastError = fmt.Sprintf("public port %d is outside the configured range %d-%d", publicPort, tm.portStart, tm.portEnd)
	}

	tm.tunnels[tunnelID] = tunnel
	tm.publicPorts[publicPort] = tunnelID

	// 定义先落盘，绑定是它的投影：Save 失败就回滚内存并让 API 返回 5xx。
	if err := tm.persistDefinitionsLocked(); err != nil {
		delete(tm.tunnels, tunnelID)
		if tm.publicPorts[publicPort] == tunnelID {
			delete(tm.publicPorts, publicPort)
		}
		return fmt.Errorf("%w: %v", errTunnelPersist, err)
	}
	tm.rebuildTunnelOwnerLocked()

	slog.Info("tunnel definition created",
		"tunnel_id", tunnelID,
		"client_id", clientID,
		"public_port", publicPort,
		"exposure", normalizedExposure,
		"bind_addr", bindAddr,
		"local_addr", localAddr,
		"local_port", localPort)

	return nil
}

// TunnelOwner 返回隧道的归属设备。数据面只读这个不可变索引：建删隧道时
// 持 tm.mu 写盘（fsync）不会阻塞隧道数据转发。
func (tm *TunnelManager) TunnelOwner(tunnelID string) (string, bool) {
	index := tm.tunnelOwner.Load()
	if index == nil {
		return "", false
	}
	clientID, ok := (*index)[tunnelID]
	return clientID, ok
}

// rebuildTunnelOwnerLocked 重建数据面索引并整体替换。调用方必须持有 tm.mu；
// 读路径只 atomic.Load，永远不反向取 tm.mu。
func (tm *TunnelManager) rebuildTunnelOwnerLocked() {
	index := make(map[string]string, len(tm.tunnels))
	for tunnelID, tunnel := range tm.tunnels {
		index[tunnelID] = tunnel.ClientID
	}
	tm.tunnelOwner.Store(&index)
}

// GetTunnel 返回定义快照，供管理面 API 使用（允许等 tm.mu）。
func (tm *TunnelManager) GetTunnel(tunnelID string) (Tunnel, bool) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	tunnel, ok := tm.tunnels[tunnelID]
	if !ok {
		return Tunnel{}, false
	}
	return *tunnel, true
}

// ListTunnels 返回所有隧道
func (tm *TunnelManager) ListTunnels() []Tunnel {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	tunnels := make([]Tunnel, 0, len(tm.tunnels))
	for _, t := range tm.tunnels {
		tunnels = append(tunnels, *t)
	}
	sort.Slice(tunnels, func(i, j int) bool {
		return tunnels[i].CreatedAt.Before(tunnels[j].CreatedAt)
	})
	return tunnels
}

// ListTunnelsByClient 返回指定客户端的隧道
func (tm *TunnelManager) ListTunnelsByClient(clientID string) []Tunnel {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	var tunnels []Tunnel
	for _, t := range tm.tunnels {
		if t.ClientID == clientID {
			tunnels = append(tunnels, *t)
		}
	}
	sort.Slice(tunnels, func(i, j int) bool {
		return tunnels[i].CreatedAt.Before(tunnels[j].CreatedAt)
	})
	return tunnels
}

// DeleteTunnel 删除定义：先删定义并同步落盘（失败则原样恢复），再关
// listener、断外部连接、释放端口。离线定义也能删。
func (tm *TunnelManager) DeleteTunnel(tunnelID string) (*Tunnel, error) {
	tm.mu.Lock()
	tunnel, ok := tm.tunnels[tunnelID]
	if !ok {
		tm.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", errTunnelNotFound, tunnelID)
	}
	delete(tm.tunnels, tunnelID)
	if err := tm.persistDefinitionsLocked(); err != nil {
		tm.tunnels[tunnelID] = tunnel
		tm.mu.Unlock()
		return nil, fmt.Errorf("persist tunnel definition removal: %w", err)
	}
	tm.closeListenerLocked(tunnel.PublicPort)
	tm.closeTunnelConnectionsLocked(tunnelID)
	delete(tm.publicPorts, tunnel.PublicPort)
	tm.rebuildTunnelOwnerLocked()
	client := tunnel.Client
	out := *tunnel
	tm.mu.Unlock()

	// 定义已经不存在；通知失败只影响 agent 侧残留，不影响定义。
	if client != nil {
		if err := sendTunnelClose(client, tunnelID); err != nil {
			slog.Warn("failed to notify agent about tunnel deletion", "tunnel_id", tunnelID, "error", err)
		}
	}
	slog.Info("tunnel definition deleted", "tunnel_id", tunnelID)
	return &out, nil
}

// closeListenerLocked 关掉并移除某端口的 listener。调用方必须持有 tm.mu。
func (tm *TunnelManager) closeListenerLocked(port int) {
	if listener, ok := tm.listeners[port]; ok {
		listener.Close()
		delete(tm.listeners, port)
	}
}

func (tm *TunnelManager) maxTunnelsPerClient() int {
	if tm.server == nil || tm.server.stateStore == nil {
		return 0
	}
	return tm.server.stateStore.GetSettings().MaxTunnelsPerClient
}

// DetachClient 断开设备时调用：关掉该设备所有 listener 与外部连接，但保留
// 定义和端口。定义留下才能在下一次 register_ok 之后原端口重放。
//
// client 是正在断开的那个连接，nil 表示不做身份校验（单测直接驱动）。设备
// 已经有新连接时直接跳过：旧连接的收尾晚到时，不能拆掉新连接刚恢复的绑定。
func (tm *TunnelManager) DetachClient(clientID string, client *Client) {
	now := time.Now()
	tm.mu.Lock()
	// 身份校验放在锁内：检查与解绑之间不能有注册新连接的窗口。锁序是
	// tm.mu → clients.mu，与 applyTunnel 的 isCurrentClient 一致。
	if client != nil && tm.server != nil && tm.server.clients != nil {
		if current, ok := tm.server.clients.Get(clientID); ok && current != client {
			tm.mu.Unlock()
			slog.Debug("skip detach: the device already reconnected",
				"client_id", clientID)
			return
		}
	}
	detached := 0
	for tunnelID, tunnel := range tm.tunnels {
		if tunnel.ClientID != clientID {
			continue
		}
		// wasBound 必须在清 Client 之前取：断开的时刻只对「这次真的断开的」
		// 隧道有意义。waiting_device / apply_failed / out_of_range 本来就没绑上，
		// 它们的时间戳是故障发生的时刻，不能被之后每一次设备掉线覆盖。
		wasBound := tunnel.Client != nil
		tm.closeListenerLocked(tunnel.PublicPort)
		tm.closeTunnelConnectionsLocked(tunnelID)
		tunnel.Client = nil
		tunnel.applying = false
		tunnel.retrying = false
		if tunnel.Status != TunnelStatusOutOfRange {
			tunnel.Status = TunnelStatusWaitingDevice
			tunnel.LastError = ""
		}
		if wasBound {
			disconnectedAt := now
			tunnel.LastDisconnectAt = &disconnectedAt
		}
		detached++
	}
	// 只标脏、不同步落盘：这里持着 tm.mu，全量 fsync 会卡住所有隧道操作。
	// 紧接着 readLoop 记录设备断线时也会标脏，同步循环会把两者一次写下去。
	if detached > 0 && tm.server != nil && tm.server.stateStore != nil {
		tm.server.stateStore.SetTunnelDefinitions(tm.definitionsLocked())
	}
	tm.mu.Unlock()
	if detached > 0 {
		slog.Info("tunnel definitions detached from device", "client_id", clientID, "count", detached)
	}
}

// RemoveClientTunnelsRuntime 清理某设备在 TunnelManager 中的运行时条目
// （listener/端口/外部连接），不再重复写盘。用于状态层已经原子删除设备与
// 定义之后收尾；失败路径由调用方在落盘成功后调用。
func (tm *TunnelManager) RemoveClientTunnelsRuntime(clientID string) int {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	removed := 0
	var removedList []*Tunnel
	for tunnelID, tunnel := range tm.tunnels {
		if tunnel.ClientID == clientID {
			delete(tm.tunnels, tunnelID)
			removedList = append(removedList, tunnel)
			removed++
		}
	}
	if removed == 0 {
		return 0
	}
	tm.rebuildTunnelOwnerLocked()
	for _, tunnel := range removedList {
		tm.closeListenerLocked(tunnel.PublicPort)
		tm.closeTunnelConnectionsLocked(tunnel.TunnelID)
		delete(tm.publicPorts, tunnel.PublicPort)
	}
	slog.Info("tunnel runtime removed for device", "client_id", clientID, "count", removed)
	return removed
}

// RemoveClientTunnels 删除设备时调用：先删定义并同步落盘，再关 listener、
// 断外部连接、释放端口。落盘失败时定义原样保留。
func (tm *TunnelManager) RemoveClientTunnels(clientID string) error {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	var removed []*Tunnel
	for tunnelID, tunnel := range tm.tunnels {
		if tunnel.ClientID == clientID {
			delete(tm.tunnels, tunnelID)
			removed = append(removed, tunnel)
		}
	}
	if len(removed) == 0 {
		return nil
	}
	if err := tm.persistDefinitionsLocked(); err != nil {
		for _, tunnel := range removed {
			tm.tunnels[tunnel.TunnelID] = tunnel
		}
		return fmt.Errorf("%w: %v", errTunnelPersist, err)
	}
	tm.rebuildTunnelOwnerLocked()
	for _, tunnel := range removed {
		tm.closeListenerLocked(tunnel.PublicPort)
		tm.closeTunnelConnectionsLocked(tunnel.TunnelID)
		delete(tm.publicPorts, tunnel.PublicPort)
	}
	slog.Info("tunnel definitions removed for device", "client_id", clientID, "count", len(removed))
	return nil
}

func (tm *TunnelManager) CloseAll() {
	// 先停采样协程再取 tm.mu：采样协程会拿 tm.mu.RLock，反过来等它会死锁。
	tm.StopRateTracker()

	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.closed = true

	// 清空 extConns 与 stop() 分离：stop 会关连接并唤醒 writer 协程，
	// 后者回来抢 extMu 时不能和这里互相等待。
	tm.extMu.Lock()
	conns := make([]*ExternalConn, 0, len(tm.extConns))
	for _, ec := range tm.extConns {
		conns = append(conns, ec)
	}
	tm.extConns = make(map[string]*ExternalConn)
	tm.extMu.Unlock()
	for _, ec := range conns {
		ec.stop()
	}
	for _, listener := range tm.listeners {
		listener.Close()
	}

	tm.listeners = make(map[int]net.Listener)
	tm.tunnels = make(map[string]*Tunnel)
	tm.publicPorts = make(map[int]string)
	tm.rebuildTunnelOwnerLocked()

	slog.Info("all tunnels closed")
}

// StartRateTracker 启动每秒一次的速率采样。幂等；Server.Start 调用。
func (tm *TunnelManager) StartRateTracker() {
	if tm.rateStopCh == nil {
		return
	}
	tm.rateOnce.Do(func() {
		tm.rateWG.Add(1)
		go func() {
			defer tm.rateWG.Done()
			ticker := time.NewTicker(tunnelRateSampleInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					tm.sampleRates()
				case <-tm.rateStopCh:
					return
				}
			}
		}()
	})
}

// StopRateTracker 停止采样并等待协程退出。幂等。
func (tm *TunnelManager) StopRateTracker() {
	if tm.rateStopCh == nil {
		return
	}
	select {
	case <-tm.rateStopCh:
	default:
		tm.rateStopOnce.Do(func() {
			close(tm.rateStopCh)
		})
	}
	tm.rateWG.Wait()
}

// sampleRates 算一个采样周期的速率。取隧道列表只持 tm.mu 一小会儿；统计
// 更新全走 atomic，不与数据面或 fsync 抢锁。
func (tm *TunnelManager) sampleRates() {
	tm.sampleRatesAt(time.Now())
}

// sampleRatesAt 是 sampleRates 的可注入时间版本：流量历史的桶边界要能被测试
// 精确控制，真实路径永远走 time.Now()。
func (tm *TunnelManager) sampleRatesAt(now time.Time) {
	tm.mu.RLock()
	tunnels := make([]*Tunnel, 0, len(tm.tunnels))
	for _, tunnel := range tm.tunnels {
		tunnels = append(tunnels, tunnel)
	}
	tm.mu.RUnlock()

	for _, tunnel := range tunnels {
		tunnel.stats.sample(now)
	}
}

// UpdateTunnel 修改定义并同步落盘；落盘成功后，若设备在线则重绑并重放
// tunnel_open。apply 失败只改 status/last_error，不回滚定义（与创建一致）。
func (tm *TunnelManager) UpdateTunnel(tunnelID string, localAddr string, localPort int, newPublicPort int, protocol string, exposure string) (*Tunnel, error) {
	tm.mu.Lock()
	if tm.closed {
		tm.mu.Unlock()
		return nil, fmt.Errorf("tunnel manager is shutting down")
	}
	tunnel, ok := tm.tunnels[tunnelID]
	if !ok {
		tm.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", errTunnelNotFound, tunnelID)
	}

	effectiveExposure := exposure
	if strings.TrimSpace(effectiveExposure) == "" {
		effectiveExposure = tunnel.Exposure
	}
	normalizedExposure, bindAddr, err := normalizeTunnelExposure(effectiveExposure)
	if err != nil {
		tm.mu.Unlock()
		return nil, err
	}
	targetPort := tunnel.PublicPort
	if newPublicPort > 0 {
		targetPort = newPublicPort
	}
	if targetPort < tm.portStart || targetPort > tm.portEnd {
		tm.mu.Unlock()
		return nil, fmt.Errorf("public port %d out of range [%d, %d]", targetPort, tm.portStart, tm.portEnd)
	}
	if existingID, used := tm.publicPorts[targetPort]; used && existingID != "" && existingID != tunnelID {
		tm.mu.Unlock()
		return nil, fmt.Errorf("public port %d already in use", targetPort)
	}

	previous := *tunnel
	client := tunnel.Client
	oldPort := tunnel.PublicPort
	portChanged := targetPort != oldPort
	bindChanged := bindAddr != tunnel.BindAddr
	targetChanged := localAddr != tunnel.LocalAddr || localPort != tunnel.LocalPort || protocol != tunnel.Protocol
	if !portChanged && !bindChanged && !targetChanged {
		out := *tunnel
		tm.mu.Unlock()
		return &out, nil
	}

	tunnel.PublicPort = targetPort
	tunnel.Exposure = normalizedExposure
	tunnel.BindAddr = bindAddr
	tunnel.LocalAddr = localAddr
	tunnel.LocalPort = localPort
	tunnel.Protocol = protocol
	tunnel.Client = nil
	tunnel.Status = TunnelStatusWaitingDevice
	tunnel.LastError = ""
	if portChanged {
		delete(tm.publicPorts, oldPort)
		tm.publicPorts[targetPort] = tunnelID
	}

	// 定义先落盘：失败就整体回滚，连 listener 都不动。
	if err := tm.persistDefinitionsLocked(); err != nil {
		*tunnel = previous
		if portChanged {
			delete(tm.publicPorts, targetPort)
			tm.publicPorts[oldPort] = tunnelID
		}
		tm.mu.Unlock()
		return nil, fmt.Errorf("%w: %v", errTunnelPersist, err)
	}
	tm.rebuildTunnelOwnerLocked()

	// 定义已经换了：正在途中的那次 apply 是旧定义的投影，必须作废。否则
	// 它在 tunnel_open 写成功之后会把状态改回 active，而它对应的 listener
	// 刚在这里被关掉——面板显示“已连接”，实际没有任何监听。
	if tunnel.applying {
		tunnel.applying = false
		tunnel.applySeq++
	}

	// 落盘成功后才动绑定：旧 listener 不再属于这条定义。
	if portChanged || bindChanged {
		tm.closeListenerLocked(oldPort)
		if portChanged {
			delete(tm.publicPorts, oldPort)
		}
	}
	if targetChanged || portChanged || bindChanged {
		tm.closeTunnelConnectionsLocked(tunnelID)
	}
	out := *tunnel
	tm.mu.Unlock()

	// 设备在线才重绑；离线时定义已经保存，等下次重连。
	if client == nil {
		client = tm.currentClient(out.ClientID)
	}
	if client == nil {
		return &out, nil
	}
	if targetChanged || portChanged || bindChanged {
		if err := sendTunnelClose(client, tunnelID); err != nil {
			slog.Warn("failed to notify agent about tunnel update", "tunnel_id", tunnelID, "error", err)
		}
	}
	updated, err := tm.applyTunnel(tunnelID, client)
	if err != nil {
		return &out, err
	}
	slog.Info("tunnel updated",
		"tunnel_id", tunnelID,
		"public_port", updated.PublicPort,
		"exposure", updated.Exposure,
		"local_addr", updated.LocalAddr,
		"local_port", updated.LocalPort)
	return &updated, nil
}

// closeTunnelConnectionsLocked closes all external connections of a tunnel.
// The caller must hold tm.mu；函数内部再取 extMu（锁序 tm.mu -> extMu）。
// stop() 放在 extMu 之外：它关连接，会让 writer 协程回来抢 extMu。
func (tm *TunnelManager) closeTunnelConnectionsLocked(tunnelID string) {
	tm.extMu.Lock()
	var conns []*ExternalConn
	for connID, ec := range tm.extConns {
		if ec.TunnelID == tunnelID {
			conns = append(conns, ec)
			delete(tm.extConns, connID)
		}
	}
	tm.extMu.Unlock()
	for _, ec := range conns {
		ec.stop()
	}
}

// AddExternalConn registers a public-side connection. It fails when the
// tunnel disappeared between accept and registration, or when the per-tunnel /
// global external connection cap is reached.
//
// 上限在这里（锁内）判定：先通过再登记会留出「两个 accept 同时挤过」的
// 窗口。计数直接数 extConns——端口限流已经把 accept 速率压到每分钟个位数，
// 遍历这点开销可以忽略，不值得再维护一份容易失同步的计数。
func (tm *TunnelManager) AddExternalConn(connID, tunnelID string, conn net.Conn) error {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tunnel, ok := tm.tunnels[tunnelID]
	if !ok {
		return fmt.Errorf("tunnel not found: %s", tunnelID)
	}

	// 计数与登记都在 extMu 内：并发 accept 不能同时挤过上限。持锁顺序
	// tm.mu -> extMu，与其他路径一致。
	tm.extMu.Lock()
	perTunnel := 0
	for _, ec := range tm.extConns {
		if ec.TunnelID == tunnelID {
			perTunnel++
		}
	}
	if perTunnel >= maxExternalConnsPerTunnel {
		tm.extMu.Unlock()
		return fmt.Errorf("%w: tunnel %s has %d", errExternalConnPerTunnelLimit, tunnelID, perTunnel)
	}
	if len(tm.extConns) >= maxExternalConnsTotal {
		tm.extMu.Unlock()
		return fmt.Errorf("%w: %d active", errExternalConnGlobalLimit, len(tm.extConns))
	}
	ec := newExternalConn(connID, tunnelID, conn)
	ec.stats = tunnel.stats
	tm.extConns[connID] = ec
	tm.extMu.Unlock()

	go tm.runExternalWriter(connID, ec)
	return nil
}

// externalConnAllowed 判定公网侧的新连接能不能接入。顺序是定稿语义：
// 手动封禁 → 全局白名单 → 自动封禁 → 设备白名单 → 扫描观察 → (IP,端口) 限流。
//
// 与改动前最关键的一条差别：**限流拒绝不再计违规**。原来每一次限流拒绝都记
// 一次违规，一次 SPA 页面加载（几十个隧道连接）就能把一个正常用户的 IP 打成
// 「扫描器」封 24 小时——线上 newapi 就是这么被封的。现在自动封禁只剩两个来源：
// 登录爆破（login）与 6 个不同公网端口 / 10 分钟的多端口扫描（scan）。
//
// loopback 的放行留在 accept 循环里，它判断的是部署形态而不是安全策略。
func (tm *TunnelManager) externalConnAllowed(tunnel *Tunnel, remoteIP string) bool {
	return tm.externalConnAllowedSnapshot(snapshotTunnel(tunnel), remoteIP)
}

func (tm *TunnelManager) externalConnAllowedSnapshot(tunnel tunnelSnapshot, remoteIP string) bool {
	if tm.server == nil {
		return true
	}
	blacklist := tm.server.blacklist

	// 手动封禁连全局白名单都不豁免：管理员明确说了不许。
	if blacklist != nil && blacklist.IsManuallyBlacklisted(remoteIP) {
		slog.Warn("external connection from manually blacklisted IP, rejecting",
			"remote_ip", remoteIP, "tunnel_id", tunnel.TunnelID)
		return false
	}
	if tm.server.IsGloballyWhitelisted(remoteIP) {
		return true
	}
	// 自动封禁排在白名单之后：白名单是「这个来源可信」，不该被自动判定推翻。
	if blacklist != nil && blacklist.IsAutoBlacklisted(remoteIP) {
		slog.Warn("external connection from auto-blacklisted IP, rejecting",
			"remote_ip", remoteIP, "tunnel_id", tunnel.TunnelID)
		return false
	}
	if tm.server.deviceMgr != nil && tunnel.ClientID != "" {
		// 设备白名单按设备缓存编译结果，accept 路径不再每次重建 matcher。
		if matcher := tm.server.deviceMgr.IPWhitelistMatcher(tunnel.ClientID); matcher != nil && matcher.Match(remoteIP) {
			slog.Debug("external connection whitelisted, bypassing rate limit",
				"remote_ip", remoteIP, "tunnel_id", tunnel.TunnelID, "client_id", tunnel.ClientID)
			return true
		}
	}
	// 扫描观察：命中说明这个 IP 在窗口内摸过 threshold 个不同公网端口，记一次
	// scan 违规（AddViolation 自己取 bm.mu，必须在 ObservePublicPort 出锁之后调），
	// 但**不拒绝当前连接**——单条连接证明不了是扫描。
	if blacklist != nil && blacklist.ObservePublicPort(remoteIP, tunnel.PublicPort) {
		blacklist.AddViolation(remoteIP, "scan")
	}
	if tm.server.portLimiter == nil {
		return true
	}
	// 限流键带端口：同一 IP 对同一端口的访问才共享预算，摸新端口不会重置
	// 已用额度；IPv6 仍按 /64 聚合，换地址逃不掉。
	limitKey := clientIPKey(remoteIP) + "|" + strconv.Itoa(tunnel.PublicPort)
	if tm.server.portLimiter.Allow(limitKey) {
		return true
	}
	slog.Warn("external connection rate limited (anti-scanning)",
		"remote_ip", remoteIP, "key", limitKey, "tunnel_id", tunnel.TunnelID)
	return false
}

// externalIdleTimeout 返回公网连接的空闲读超时。未配置时用默认值，测试里
// 直接构造的 Server（没有 config）也走默认，不会退化成 0 导致立即超时。
func (tm *TunnelManager) externalIdleTimeout() time.Duration {
	if tm.server != nil && tm.server.config != nil {
		if configured := tm.server.config.Tunnel.ExternalIdleTimeout; configured > 0 {
			return configured
		}
	}
	return defaultExternalIdleTimeout
}

// RemoveExternalConn removes and closes an external connection.
func (tm *TunnelManager) RemoveExternalConn(connID string) {
	tm.extMu.Lock()
	ec := tm.extConns[connID]
	delete(tm.extConns, connID)
	tm.extMu.Unlock()
	if ec != nil {
		ec.stop()
	}
}

// RemoveExternalConnIfTunnel 只删除确实属于指定隧道的连接，防止设备借
// tunnel_error / 解密失败分支关闭其它设备的连接。
func (tm *TunnelManager) RemoveExternalConnIfTunnel(connID, tunnelID string) {
	tm.extMu.Lock()
	ec := tm.extConns[connID]
	if ec == nil || ec.TunnelID != tunnelID {
		tm.extMu.Unlock()
		return
	}
	delete(tm.extConns, connID)
	tm.extMu.Unlock()
	ec.stop()
}

func (tm *TunnelManager) removeExternalConnIfMatch(connID string, ec *ExternalConn) {
	tm.extMu.Lock()
	if tm.extConns[connID] == ec {
		delete(tm.extConns, connID)
	}
	tm.extMu.Unlock()
}

func (tm *TunnelManager) runExternalWriter(connID string, ec *ExternalConn) {
	for {
		select {
		case <-ec.done:
			return
		case chunk := <-ec.queue:
			ec.pendingBytes.Add(-int64(len(chunk.data)))
			ec.signalSpace()
			if len(chunk.data) > 0 {
				ec.Conn.SetWriteDeadline(time.Now().Add(externalWriteTimeout))
				err := writeFull(ec.Conn, chunk.data)
				ec.Conn.SetWriteDeadline(time.Time{})
				if err != nil {
					slog.Debug("external connection write failed", "conn_id", connID, "error", err)
					ec.stop()
					tm.removeExternalConnIfMatch(connID, ec)
					tm.sendTunnelEOFToTunnel(ec.TunnelID, connID)
					return
				}
				ec.stats.addTX(uint64(len(chunk.data)))
			}
			if chunk.eof {
				ec.stop()
				tm.removeExternalConnIfMatch(connID, ec)
				return
			}
		}
	}
}

// tunnelSnapshot 是 accept 路径从 tm.mu 内复制的不可变字段快照。数据面
// 绝不把 *Tunnel 指针带出锁外读取，否则与 UpdateTunnel 的原地修改构成竞态。
type tunnelSnapshot struct {
	TunnelID   string
	ClientID   string
	PublicPort int
	stats      *tunnelStats
}

func snapshotTunnel(t *Tunnel) tunnelSnapshot {
	if t == nil {
		return tunnelSnapshot{}
	}
	return tunnelSnapshot{
		TunnelID:   t.TunnelID,
		ClientID:   t.ClientID,
		PublicPort: t.PublicPort,
		stats:      t.stats,
	}
}

// acceptLoop 接受外部连接
func (tm *TunnelManager) acceptLoop(publicPort int, tunnelID string) {
	tm.mu.RLock()
	listener, ok := tm.listeners[publicPort]
	_, tunnelOk := tm.tunnels[tunnelID]
	tm.mu.RUnlock()

	if !ok || !tunnelOk {
		slog.Error("acceptLoop: listener or tunnel not found",
			"public_port", publicPort,
			"tunnel_id", tunnelID)
		return
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			tm.mu.RLock()
			currentListener, stillOk := tm.listeners[publicPort]
			tm.mu.RUnlock()
			if !stillOk || currentListener != listener {
				return
			}
			slog.Warn("accept error", "public_port", publicPort, "error", err)
			// 永久性错误（如 fd 耗尽）时避免无退避热循环。
			time.Sleep(50 * time.Millisecond)
			continue
		}

		remoteIP := extractIP(conn.RemoteAddr().String())

		// 在同一把锁内取不可变快照 + 当前 Client 指针，避免无锁读被更新
		// 或删除的 *Tunnel。
		tm.mu.RLock()
		currentTunnel := tm.tunnels[tunnelID]
		var snap tunnelSnapshot
		var activeClient *Client
		if currentTunnel != nil {
			snap = snapshotTunnel(currentTunnel)
			activeClient = currentTunnel.Client
		}
		tm.mu.RUnlock()
		if currentTunnel == nil {
			conn.Close()
			return
		}

		if isLoopbackIP(remoteIP) {
			slog.Debug("external connection from localhost, bypassing rate limit",
				"tunnel_id", tunnelID)
		} else if !tm.externalConnAllowedSnapshot(snap, remoteIP) {
			conn.Close()
			continue
		}

		connID := tunnelID + "-" + uuid.NewString()
		go tm.handleExternalConnSnapshot(connID, snap, activeClient, conn)
	}
}

// handleExternalConn 保留 *Tunnel 签名供测试直接驱动；生产路径使用
// handleExternalConnSnapshot 传不可变快照。
func (tm *TunnelManager) handleExternalConn(connID string, tunnel *Tunnel, client *Client, extConn net.Conn) {
	tm.handleExternalConnSnapshot(connID, snapshotTunnel(tunnel), client, extConn)
}

// handleExternalConnSnapshot reads from the public connection and forwards frames to
// the agent. client 是 accept 那一刻的连接快照。
func (tm *TunnelManager) handleExternalConnSnapshot(connID string, snap tunnelSnapshot, client *Client, extConn net.Conn) {
	common.TuneTCPConn(extConn)

	tunnelID := snap.TunnelID
	if client == nil || tm.server == nil {
		extConn.Close()
		return
	}
	if err := tm.AddExternalConn(connID, tunnelID, extConn); err != nil {
		if errors.Is(err, errExternalConnPerTunnelLimit) || errors.Is(err, errExternalConnGlobalLimit) {
			slog.Warn("external connection rejected: connection limit reached",
				"tunnel_id", tunnelID,
				"remote", extConn.RemoteAddr(),
				"error", err)
		}
		extConn.Close()
		return
	}
	defer func() {
		tm.RemoveExternalConn(connID)
		tm.sendTunnelEOF(tunnelID, connID, client)
	}()

	slog.Debug("external connection accepted",
		"conn_id", connID,
		"tunnel_id", tunnelID,
		"remote", extConn.RemoteAddr())

	bufPtr := bufPool.Get().(*[]byte)
	buf := *bufPtr
	defer bufPool.Put(bufPtr)

	idleTimeout := tm.externalIdleTimeout()
	for {
		extConn.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err := extConn.Read(buf)
		if n > 0 {
			snap.stats.addRX(uint64(n))
			if err := tm.server.sendTunnelFrame(client, tunnelID, connID, buf[:n], false); err != nil {
				slog.Warn("failed to send tunnel_data_bin to agent", "conn_id", connID, "error", err)
				return
			}
		}
		if err != nil {
			var netErr net.Error
			switch {
			case errors.As(err, &netErr) && netErr.Timeout():
				// 空闲超时现在是常规事件（默认 10 分钟），不该按错误刷 WARN。
				slog.Debug("external conn idle timeout", "conn_id", connID, "idle_timeout", idleTimeout)
			case err == io.EOF || strings.Contains(err.Error(), "use of closed network connection"):
				slog.Debug("external conn closed", "conn_id", connID, "error", err)
			default:
				slog.Warn("external conn read error", "conn_id", connID, "error", err)
			}
			return
		}
	}
}

func (tm *TunnelManager) sendTunnelEOF(tunnelID, connID string, client *Client) {
	if client == nil || tm.server == nil {
		return
	}
	if err := tm.server.sendTunnelFrame(client, tunnelID, connID, nil, true); err != nil {
		slog.Debug("failed to send tunnel EOF frame", "tunnel_id", tunnelID, "conn_id", connID, "error", err)
	}
}

func (tm *TunnelManager) sendTunnelEOFToTunnel(tunnelID, connID string) {
	tm.mu.RLock()
	tunnel, ok := tm.tunnels[tunnelID]
	var client *Client
	if ok {
		client = tunnel.Client
	}
	tm.mu.RUnlock()
	tm.sendTunnelEOF(tunnelID, connID, client)
}

// encodeTunnelFrame encrypts (when enabled) and encodes one v1/v2 tunnel data
// frame (kept for tests / non-seq callers). Production data path uses
// sendTunnelFrame which also assigns the v3 sequence under the write lock.
func (s *Server) encodeTunnelFrame(client *Client, tunnelID, connID string, data []byte, isEOF bool) ([]byte, error) {
	if client == nil {
		return nil, fmt.Errorf("tunnel client is not connected")
	}
	if !client.EncryptionEnabled() {
		return common.EncodeBinaryTunnelDataFrame(tunnelID, connID, data, isEOF)
	}
	ctx := client.cryptoContext()
	if ctx == nil && s.cryptoMgr != nil {
		ctx = s.cryptoMgr.ContextFor(client.ClientID)
	}
	if ctx == nil {
		return nil, fmt.Errorf("encryption manager is not initialized")
	}

	version := byte(common.TunnelFrameVersionLegacy)
	if client.AADEnabled() {
		version = common.TunnelFrameVersionAAD
	}
	frame, payload, err := common.NewBinaryTunnelDataFrameVersion(tunnelID, connID, len(data)+common.TunnelEncryptionOverhead, isEOF, version)
	if err != nil {
		return nil, err
	}
	var encrypted []byte
	if version == common.TunnelFrameVersionAAD {
		encrypted, err = ctx.EncryptToAAD(payload, data, frame)
	} else {
		encrypted, err = ctx.EncryptTo(payload, data)
	}
	if err != nil {
		return nil, err
	}
	return frame[:len(frame)+len(encrypted)], nil
}

// buildOutboundTunnelFrame 在调用方已串行化 outSeq（seqMu 或 writeMu）的情况下
// 完成一帧的编码/加密（v3 时会分配并递增 outSeq）。
func (s *Server) buildOutboundTunnelFrame(client *Client, tunnelID, connID string, data []byte, isEOF bool) ([]byte, error) {
	if !client.EncryptionEnabled() {
		return common.EncodeBinaryTunnelDataFrame(tunnelID, connID, data, isEOF)
	}
	ctx := client.cryptoContext()
	if ctx == nil && s.cryptoMgr != nil {
		ctx = s.cryptoMgr.ContextFor(client.ClientID)
	}
	if ctx == nil {
		return nil, fmt.Errorf("encryption key is not available for client %s", client.ClientID)
	}
	version := byte(common.TunnelFrameVersionLegacy)
	var seq uint64
	useSeq := false
	if client.AADEnabled() {
		version = common.TunnelFrameVersionAAD
		if client.SeqEnabled() {
			version = common.TunnelFrameVersionAADSeq
			useSeq = true
		}
	}
	var header, payload []byte
	var err error
	if version == common.TunnelFrameVersionAADSeq {
		seq = client.outSeq + 1
		header, payload, err = common.NewBinaryTunnelDataFrameV3(tunnelID, connID, len(data)+common.TunnelEncryptionOverhead, isEOF, seq, common.TunnelFrameDirectionServerToAgent)
	} else {
		header, payload, err = common.NewBinaryTunnelDataFrameVersion(tunnelID, connID, len(data)+common.TunnelEncryptionOverhead, isEOF, version)
	}
	if err != nil {
		return nil, err
	}
	var encrypted []byte
	if version == common.TunnelFrameVersionLegacy {
		encrypted, err = ctx.EncryptTo(payload, data)
	} else {
		encrypted, err = ctx.EncryptToAAD(payload, data, header)
	}
	if err != nil {
		return nil, err
	}
	if useSeq {
		client.outSeq = seq
	}
	return header[:len(header)+len(encrypted)], nil
}

// sendTunnelFrame 在生产连接上把帧交给每连接单 writer 的有界队列（慢网络写
// 不阻塞多个外部连接 goroutine）；测试直接构造的无 writer Client 继续走
// writeMu 同步路径。seqMu 覆盖「编码并分配序号 + 入队」，保证序号顺序与
// 入队/写出顺序严格一致。
func (s *Server) sendTunnelFrame(client *Client, tunnelID, connID string, data []byte, isEOF bool) error {
	if client == nil {
		return fmt.Errorf("tunnel client is not connected")
	}
	if client.writerOn.Load() {
		client.seqMu.Lock()
		defer client.seqMu.Unlock()
		if client.writerClosed() {
			return errClientWriterClosed
		}
		frame, err := s.buildOutboundTunnelFrame(client, tunnelID, connID, data, isEOF)
		if err != nil {
			return err
		}
		return client.enqueueTunnelFrame(frame)
	}

	client.writeMu.Lock()
	defer client.writeMu.Unlock()
	if client.Conn == nil {
		return fmt.Errorf("tunnel client is not connected")
	}
	frame, err := s.buildOutboundTunnelFrame(client, tunnelID, connID, data, isEOF)
	if err != nil {
		return err
	}
	return client.writeMessageLocked(websocket.BinaryMessage, frame)
}

// PortStatus 端口范围状态摘要
type PortStatus struct {
	RangeStart     int   `json:"range_start"`
	RangeEnd       int   `json:"range_end"`
	TotalPorts     int   `json:"total_ports"`
	Allocated      int   `json:"allocated"`
	Unavailable    []int `json:"unavailable"`
	AvailableCount int   `json:"available_count"`
}

// SetPortRange 热更新端口范围。已在服务的 listener 不动（不切断在用的
// SSH）；未绑定的定义在新范围外标记 out_of_range，范围恢复后回到
// waiting_device。
func (tm *TunnelManager) SetPortRange(start, end int) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.portStart = start
	tm.portEnd = end
	for _, tunnel := range tm.tunnels {
		if _, bound := tm.listeners[tunnel.PublicPort]; bound {
			continue
		}
		if tunnel.PublicPort < start || tunnel.PublicPort > end {
			if tunnel.Status != TunnelStatusOutOfRange {
				tunnel.Status = TunnelStatusOutOfRange
				tunnel.LastError = fmt.Sprintf("public port %d is outside the configured range %d-%d", tunnel.PublicPort, start, end)
			}
			continue
		}
		if tunnel.Status == TunnelStatusOutOfRange {
			tunnel.Status = TunnelStatusWaitingDevice
			tunnel.LastError = ""
		}
	}
}

// GetPortStatus 返回端口范围使用状况
// TunnelCounts 是 /health 摘要里的隧道分桶。
type TunnelCounts struct {
	Active        int
	WaitingDevice int
	// Failed 统计「定义在、但没绑上」：apply_failed / port_conflict / out_of_range。
	// 它们都不会自己恢复，必须有人看见。
	Failed int
}

// CountByStatus 统计当前隧道状态分布。管理面低频调用，直接取 tm.mu 即可。
func (tm *TunnelManager) CountByStatus() TunnelCounts {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	var counts TunnelCounts
	for _, tunnel := range tm.tunnels {
		switch tunnel.Status {
		case TunnelStatusActive:
			counts.Active++
		case TunnelStatusWaitingDevice:
			counts.WaitingDevice++
		case TunnelStatusApplyFailed, TunnelStatusPortConflict, TunnelStatusOutOfRange:
			counts.Failed++
		}
	}
	return counts
}

// MarkAllDisconnected 给所有隧道记一次断开时刻并落盘，供优雅关闭使用：重启后
// 面板仍能显示「上次断开 = 发版时刻」，与真正的网络故障区分开。
func (tm *TunnelManager) MarkAllDisconnected(at time.Time) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	if len(tm.tunnels) == 0 {
		return
	}
	bound := 0
	for _, tunnel := range tm.tunnels {
		if tunnel.Client == nil {
			continue
		}
		disconnectedAt := at
		tunnel.LastDisconnectAt = &disconnectedAt
		bound++
	}
	if bound == 0 {
		return
	}
	// 关服路径随后一定会 Save（Stop 里那一次），所以这里只标脏就够。
	if tm.server != nil && tm.server.stateStore != nil {
		tm.server.stateStore.SetTunnelDefinitions(tm.definitionsLocked())
	}
}

func (tm *TunnelManager) GetPortStatus() PortStatus {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	total := tm.portEnd - tm.portStart + 1
	if total < 0 {
		total = 0
	}
	unavailable := make([]int, 0, len(tm.unavailablePorts))
	for port := range tm.unavailablePorts {
		if port >= tm.portStart && port <= tm.portEnd {
			unavailable = append(unavailable, port)
		}
	}
	sort.Ints(unavailable)

	allocated := 0
	for port := range tm.publicPorts {
		if port >= tm.portStart && port <= tm.portEnd {
			allocated++
		}
	}
	available := total - allocated - len(unavailable)
	if available < 0 {
		available = 0
	}

	return PortStatus{
		RangeStart:     tm.portStart,
		RangeEnd:       tm.portEnd,
		TotalPorts:     total,
		Allocated:      allocated,
		Unavailable:    unavailable,
		AvailableCount: available,
	}
}

// HandleAgentData enqueues data from the agent for the public connection. The
// per-connection writer drains the queue asynchronously so a slow external
// client cannot stall the shared WebSocket receive loop.
func (tm *TunnelManager) HandleAgentData(tunnelID, connID string, data []byte, isEOF bool) error {
	// 数据面只取 extMu：建删隧道时 tm.mu 里的落盘 fsync 不再挡住这里。
	tm.extMu.RLock()
	ec, ok := tm.extConns[connID]
	tm.extMu.RUnlock()

	if !ok {
		slog.Debug("external connection already closed, dropping tunnel data",
			"tunnel_id", tunnelID,
			"conn_id", connID,
			"is_eof", isEOF,
			"bytes", len(data))
		return nil
	}
	if ec.TunnelID != tunnelID {
		return fmt.Errorf("conn %s does not belong to tunnel %s", connID, tunnelID)
	}

	if !ec.push(extChunk{data: data, eof: isEOF}) {
		slog.Warn("external connection queue stalled, closing connection",
			"tunnel_id", tunnelID,
			"conn_id", connID)
		tm.RemoveExternalConn(connID)
		tm.sendTunnelEOFToTunnel(tunnelID, connID)
	}
	return nil
}

func writeFull(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func sendTunnelOpen(client *Client, tunnelID, localAddr string, localPort int, protocol string) error {
	if client == nil {
		return fmt.Errorf("tunnel client is not connected")
	}
	payloadJSON, err := json.Marshal(common.TunnelOpenPayload{
		TunnelID:  tunnelID,
		LocalAddr: localAddr,
		LocalPort: localPort,
		Protocol:  protocol,
	})
	if err != nil {
		return err
	}
	return client.WriteJSON(common.Message{Type: "tunnel_open", Payload: payloadJSON})
}

func sendTunnelClose(client *Client, tunnelID string) error {
	if client == nil {
		return fmt.Errorf("tunnel client is not connected")
	}
	payloadJSON, err := json.Marshal(common.TunnelClosePayload{TunnelID: tunnelID})
	if err != nil {
		return err
	}
	return client.WriteJSON(common.Message{Type: "tunnel_close", Payload: payloadJSON})
}

// LoadDefinitions 把持久化的定义装入管理器：只占端口，不 bind。启动时调用。
//
// 校验不过的定义直接丢弃并记 ERROR：设备不存在（孤儿外键）、设备未授权、
// exposure/protocol/local_port 非法、端口非法或重复。端口不在当前 range 的
// 定义保留，标记 out_of_range（可能只是临时改小了范围）。
func (tm *TunnelManager) LoadDefinitions(definitions []TunnelState) {
	if len(definitions) == 0 {
		return
	}
	sorted := append([]TunnelState(nil), definitions...)
	sort.Slice(sorted, func(i, j int) bool {
		return lessTunnelOrder(sorted[i].CreatedAt, sorted[i].TunnelID, sorted[j].CreatedAt, sorted[j].TunnelID)
	})

	tm.mu.Lock()
	defer tm.mu.Unlock()
	if tm.closed {
		return
	}

	reserved := make(map[int]string, len(sorted))
	loaded := 0
	for _, def := range sorted {
		if def.TunnelID == "" || def.ClientID == "" {
			slog.Error("dropping tunnel definition without tunnel_id/client_id", "definition", def)
			continue
		}
		if _, exists := tm.tunnels[def.TunnelID]; exists {
			slog.Error("dropping duplicate tunnel definition", "tunnel_id", def.TunnelID)
			continue
		}
		if def.PublicPort < 1 || def.PublicPort > 65535 {
			slog.Error("dropping tunnel definition with an invalid public port", "tunnel_id", def.TunnelID, "public_port", def.PublicPort)
			continue
		}
		if existingID, used := reserved[def.PublicPort]; used {
			slog.Error("dropping tunnel definition with a duplicate public port",
				"tunnel_id", def.TunnelID, "kept_tunnel_id", existingID, "public_port", def.PublicPort)
			continue
		}
		if !tm.definitionAllowed(def) {
			continue
		}
		tunnel := tunnelFromDefinition(def)
		if def.PublicPort < tm.portStart || def.PublicPort > tm.portEnd {
			tunnel.Status = TunnelStatusOutOfRange
			tunnel.LastError = fmt.Sprintf("public port %d is outside the configured range %d-%d", def.PublicPort, tm.portStart, tm.portEnd)
		}
		tm.tunnels[def.TunnelID] = tunnel
		// 端口必须在加载时就占住，否则下一个创建会把 10000 分走。
		tm.publicPorts[def.PublicPort] = def.TunnelID
		reserved[def.PublicPort] = def.TunnelID
		loaded++
	}
	tm.rebuildTunnelOwnerLocked()
	slog.Info("tunnel definitions loaded", "loaded", loaded, "submitted", len(sorted))
}

// definitionAllowed 校验一条定义能否自动恢复（设备身份 + 结构完整性）。
func (tm *TunnelManager) definitionAllowed(def TunnelState) bool {
	if tm.server != nil && tm.server.stateStore != nil {
		device := tm.server.stateStore.GetDeviceByID(def.ClientID)
		if device == nil {
			slog.Error("dropping tunnel definition for a device that no longer exists",
				"tunnel_id", def.TunnelID, "client_id", def.ClientID)
			return false
		}
		if device.Status != deviceStatusAuthorized {
			slog.Error("dropping tunnel definition for an unauthorized device",
				"tunnel_id", def.TunnelID, "client_id", def.ClientID, "status", device.Status)
			return false
		}
	}
	if def.Protocol != "tcp" {
		slog.Error("dropping tunnel definition with an unsupported protocol",
			"tunnel_id", def.TunnelID, "protocol", def.Protocol)
		return false
	}
	if _, _, err := normalizeTunnelExposure(def.Exposure); err != nil {
		slog.Error("dropping tunnel definition with an invalid exposure",
			"tunnel_id", def.TunnelID, "exposure", def.Exposure, "error", err)
		return false
	}
	if def.LocalPort < 1 || def.LocalPort > 65535 || strings.TrimSpace(def.LocalAddr) == "" {
		slog.Error("dropping tunnel definition with an invalid target",
			"tunnel_id", def.TunnelID, "local_addr", def.LocalAddr, "local_port", def.LocalPort)
		return false
	}
	return true
}

// definitionsLocked 返回按创建时间排序的定义快照。调用方必须持有 tm.mu。
func (tm *TunnelManager) definitionsLocked() []TunnelState {
	definitions := make([]TunnelState, 0, len(tm.tunnels))
	for _, tunnel := range tm.tunnels {
		definitions = append(definitions, tunnel.definition())
	}
	sort.Slice(definitions, func(i, j int) bool {
		return lessTunnelOrder(definitions[i].CreatedAt, definitions[i].TunnelID, definitions[j].CreatedAt, definitions[j].TunnelID)
	})
	return definitions
}

// persistDefinitionsLocked 把当前定义同步写进 state。调用方必须持有 tm.mu；
// 保存失败时 state 里的定义恢复原样，调用方负责回滚自己的内存变更。
func (tm *TunnelManager) persistDefinitionsLocked() error {
	if tm.server == nil || tm.server.stateStore == nil {
		return nil
	}
	return tm.server.stateStore.ReplaceTunnels(tm.definitionsLocked())
}

// ApplyTunnel 把一条定义绑定到它的当前连接：必要时 bind，再写 tunnel_open。
// 返回最新的定义视图；绑定失败不会删除定义或改变端口。
func (tm *TunnelManager) ApplyTunnel(tunnelID string) (Tunnel, error) {
	tm.mu.RLock()
	tunnel, ok := tm.tunnels[tunnelID]
	var client *Client
	var clientID string
	var snapshot Tunnel
	if ok {
		client = tunnel.Client
		clientID = tunnel.ClientID
		snapshot = *tunnel
	}
	tm.mu.RUnlock()
	if !ok {
		return Tunnel{}, fmt.Errorf("%w: %s", errTunnelNotFound, tunnelID)
	}
	if client == nil {
		client = tm.currentClient(clientID)
	}
	if client == nil {
		return snapshot, nil
	}
	return tm.applyTunnel(tunnelID, client)
}

// RetryTunnel 手动重试一次绑定（排障入口）。已 active 时幂等返回当前状态；
// 设备离线返回 errTunnelOffline。
func (tm *TunnelManager) RetryTunnel(tunnelID string) (Tunnel, error) {
	tm.mu.RLock()
	tunnel, ok := tm.tunnels[tunnelID]
	var snapshot Tunnel
	var client *Client
	if ok {
		snapshot = *tunnel
		client = tunnel.Client
	}
	tm.mu.RUnlock()
	if !ok {
		return Tunnel{}, fmt.Errorf("%w: %s", errTunnelNotFound, tunnelID)
	}
	if client != nil && !tm.isCurrentClient(client) {
		// 连接指针是旧的（设备已断开或已重连），按离线处理。
		client = nil
	}
	if snapshot.Status == TunnelStatusActive && client != nil {
		return snapshot, nil
	}
	if client == nil {
		client = tm.currentClient(snapshot.ClientID)
	}
	if client == nil {
		return snapshot, errTunnelOffline
	}
	return tm.applyTunnel(tunnelID, client)
}

// RestoreClient 在 register_ok 写成功之后重放该设备的全部定义。按创建时间
// 顺序逐条 apply，失败互不影响；旧连接上的迟到 restore 会因 IsCurrent 失败
// 而自行终止。
func (tm *TunnelManager) RestoreClient(client *Client) {
	if client == nil || client.ClientID == "" {
		return
	}
	tm.mu.RLock()
	tunnels := make([]Tunnel, 0)
	for _, tunnel := range tm.tunnels {
		if tunnel.ClientID == client.ClientID {
			tunnels = append(tunnels, *tunnel)
		}
	}
	tm.mu.RUnlock()
	sort.Slice(tunnels, func(i, j int) bool {
		return lessTunnelOrder(tunnels[i].CreatedAt, tunnels[i].TunnelID, tunnels[j].CreatedAt, tunnels[j].TunnelID)
	})

	for _, tunnel := range tunnels {
		if !tm.isCurrentClient(client) {
			return
		}
		if _, err := tm.applyTunnel(tunnel.TunnelID, client); err != nil {
			slog.Warn("failed to restore tunnel definition", "tunnel_id", tunnel.TunnelID, "client_id", client.ClientID, "error", err)
		}
	}
}

// applyTunnel 是唯一的绑定入口：range 检查 → bind → 锁外写 tunnel_open →
// 标记 active。applying/retrying 保证同一条定义不会被并发重复绑定。
func (tm *TunnelManager) applyTunnel(tunnelID string, client *Client) (Tunnel, error) {
	tm.mu.Lock()
	tunnel, ok := tm.tunnels[tunnelID]
	if !ok {
		tm.mu.Unlock()
		return Tunnel{}, fmt.Errorf("%w: %s", errTunnelNotFound, tunnelID)
	}
	if tm.closed {
		out := *tunnel
		tm.mu.Unlock()
		return out, nil
	}
	if client == nil || client.ClientID != tunnel.ClientID {
		out := *tunnel
		tm.mu.Unlock()
		return out, errTunnelOffline
	}
	if tunnel.applying || !tm.isCurrentClient(client) {
		out := *tunnel
		tm.mu.Unlock()
		return out, nil
	}
	if tunnel.Client == client && tunnel.Status == TunnelStatusActive {
		out := *tunnel
		tm.mu.Unlock()
		return out, nil
	}
	if tunnel.PublicPort < tm.portStart || tunnel.PublicPort > tm.portEnd {
		tunnel.Status = TunnelStatusOutOfRange
		tunnel.LastError = fmt.Sprintf("public port %d is outside the configured range %d-%d", tunnel.PublicPort, tm.portStart, tm.portEnd)
		tunnel.Client = nil
		tm.closeListenerLocked(tunnel.PublicPort)
		out := *tunnel
		tm.mu.Unlock()
		return out, nil
	}

	tunnel.applying = true
	tunnel.applySeq++
	seq := tunnel.applySeq
	if _, bound := tm.listeners[tunnel.PublicPort]; !bound {
		ln, err := net.Listen("tcp", listenAddrForBind(tunnel.BindAddr, tunnel.PublicPort))
		if err != nil {
			tunnel.Status = TunnelStatusPortConflict
			tunnel.LastError = err.Error()
			tunnel.Client = nil
			tunnel.applying = false
			startRetry := !tunnel.retrying
			if startRetry {
				tunnel.retrying = true
			}
			out := *tunnel
			tm.mu.Unlock()
			slog.Warn("tunnel port is occupied; keeping the reserved port",
				"tunnel_id", tunnelID, "public_port", out.PublicPort, "bind_addr", out.BindAddr, "error", err)
			auditSystem(auditEventTunnelApplyFailed, "tunnel:"+tunnelID, "apply", "failed", TunnelStatusPortConflict,
				slog.Int("public_port", out.PublicPort), slog.String("bind_addr", out.BindAddr),
				slog.String("error", err.Error()))
			if startRetry {
				// 参数按值捕获：协程只认启动那一刻的配置，之后不再读管理器字段。
				go tm.retryPortConflict(tunnelID, client,
					append([]time.Duration(nil), tm.retryDelays...), tm.retryWindow, tm.retryExitHook)
			}
			return out, nil
		}
		tm.listeners[tunnel.PublicPort] = ln
		go tm.acceptLoop(tunnel.PublicPort, tunnelID)
	}
	out := *tunnel
	tm.mu.Unlock()

	if tunnelOpenHook != nil {
		tunnelOpenHook(tunnelID)
	}

	// bind 之后、写 tunnel_open 之前定义可能又被改掉（UpdateTunnel 会作废
	// 这次 apply）：再确认一次，别把基于旧定义的 tunnel_open 发出去。
	tm.mu.RLock()
	current, exists := tm.tunnels[tunnelID]
	stale := !exists || !current.applying || current.applySeq != seq
	tm.mu.RUnlock()
	if stale {
		return out, nil
	}

	// WS 写在锁外：慢连接不能卡住其他隧道管理。
	if err := sendTunnelOpen(client, tunnelID, out.LocalAddr, out.LocalPort, out.Protocol); err != nil {
		tm.mu.Lock()
		// 只有“还是我这一次 apply”才允许清理：applying 被断开/删除清掉，
		// 或新一次 apply 已经接手（applySeq 变了）时，这次写入已经过期。
		if current, ok := tm.tunnels[tunnelID]; ok && current.applying && current.applySeq == seq {
			current.Status = TunnelStatusApplyFailed
			current.LastError = err.Error()
			current.Client = nil
			current.applying = false
			// 没告诉 agent，留着 listener 就是黑洞。
			tm.closeListenerLocked(current.PublicPort)
			out = *current
		}
		tm.mu.Unlock()
		slog.Warn("failed to send tunnel_open; the definition is kept and the listener is closed",
			"tunnel_id", tunnelID, "error", err)
		auditSystem(auditEventTunnelApplyFailed, "tunnel:"+tunnelID, "apply", "failed", TunnelStatusApplyFailed,
			slog.Int("public_port", out.PublicPort), slog.String("error", err.Error()))
		return out, nil
	}

	tm.mu.Lock()
	if current, ok := tm.tunnels[tunnelID]; ok && current.applying && current.applySeq == seq {
		current.Client = client
		current.Status = TunnelStatusActive
		current.LastError = ""
		current.applying = false
		current.retrying = false
		out = *current
	}
	tm.mu.Unlock()
	return out, nil
}

// retryPortConflict 在给定的重试窗口内反复尝试重新绑定被占用的
// 端口：退避序列用完后按最后一个间隔继续。成功绑定、隧道消失、设备换连接或
// 服务停止都会让协程退出；窗口用尽则停下并提示人工重试。
func (tm *TunnelManager) retryPortConflict(tunnelID string, client *Client, delays []time.Duration, window time.Duration, exitHook func(string, string)) {
	deadline := time.Now().Add(window)
	reason := "window exhausted"
	for attempt := 0; ; attempt++ {
		delay := delays[len(delays)-1]
		if attempt < len(delays) {
			delay = delays[attempt]
		}
		if time.Now().Add(delay).After(deadline) {
			// 剩余窗口不够一次完整退避：到点停手，别把最后一次探测拖过上限。
			break
		}
		if !tm.sleepForRetry(delay) {
			reason = "server stopping"
			break
		}
		if !tm.isCurrentClient(client) {
			reason = "device connection changed"
			break
		}
		tm.mu.Lock()
		tunnel, ok := tm.tunnels[tunnelID]
		stop := !ok || tunnel.ClientID != client.ClientID || tunnel.Client != nil ||
			tunnel.Status != TunnelStatusPortConflict
		tm.mu.Unlock()
		if stop {
			reason = "tunnel resolved or removed"
			break
		}
		updated, err := tm.applyTunnel(tunnelID, client)
		if err != nil {
			reason = "apply failed"
			break
		}
		if updated.Status == TunnelStatusActive {
			reason = "bound"
			break
		}
	}
	tm.finishRetry(tunnelID)
	if reason == "window exhausted" {
		tm.reportRetryExhausted(tunnelID, window)
	}
	if exitHook != nil {
		exitHook(tunnelID, reason)
	}
}

// reportRetryExhausted 在窗口用尽时确认隧道仍在冲突状态，再打一条可执行的
// WARN：告诉运维自动重试已停止、需要去面板手动重试。
func (tm *TunnelManager) reportRetryExhausted(tunnelID string, window time.Duration) {
	tm.mu.RLock()
	tunnel, ok := tm.tunnels[tunnelID]
	stillConflicted := ok && tunnel.Status == TunnelStatusPortConflict && tunnel.Client == nil
	publicPort := 0
	if ok {
		publicPort = tunnel.PublicPort
	}
	tm.mu.RUnlock()
	if !stillConflicted {
		return
	}
	slog.Warn("tunnel port is still occupied; stopped automatic retries, retry manually from the admin panel",
		"tunnel_id", tunnelID,
		"public_port", publicPort,
		"retry_window", window)
	auditSystem(auditEventTunnelApplyFailed, "tunnel:"+tunnelID, "apply", "failed", "retry_window_exhausted",
		slog.Int("public_port", publicPort), slog.Duration("retry_window", window))
}

func (tm *TunnelManager) finishRetry(tunnelID string) {
	tm.mu.Lock()
	if tunnel, ok := tm.tunnels[tunnelID]; ok {
		tunnel.retrying = false
	}
	tm.mu.Unlock()
}

// sleepForRetry 等待一次退避；服务停止时返回 false。
func (tm *TunnelManager) sleepForRetry(delay time.Duration) bool {
	if tm.server == nil || tm.server.stopCh == nil {
		time.Sleep(delay)
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-tm.server.stopCh:
		return false
	}
}

// currentClient 返回该设备当前的连接（离线为 nil）。
func (tm *TunnelManager) currentClient(clientID string) *Client {
	if tm.server == nil || tm.server.clients == nil {
		return nil
	}
	client, _ := tm.server.clients.Get(clientID)
	return client
}

// isCurrentClient 判断连接是否仍是该设备的最新连接；没有客户端注册表
// （单元测试）时视为当前。
func (tm *TunnelManager) isCurrentClient(client *Client) bool {
	if tm.server == nil || tm.server.clients == nil || client == nil {
		return true
	}
	return tm.server.clients.IsCurrent(client.ClientID, client)
}
