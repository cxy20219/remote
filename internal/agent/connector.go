package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"goremote/internal/buildinfo"
	"goremote/internal/common"
)

const (
	writeWait = 30 * time.Second
	pongWait  = 90 * time.Second
)

type Connector struct {
	serverAddr         string
	tlsEnabled         bool
	tlsCA              string
	insecureSkipVerify bool
	identity           *AgentIdentity

	// mu 只保护短字段（conn 指针/能力/关闭标志），绝不跨网络 I/O 持有；
	// writeMu 串行化 WebSocket 写并保护 outSeq。Close 只取 mu 后锁外关闭底层
	// 连接，能立即打断阻塞写/读，不会被 30s 写超时拖住。
	conn       *websocket.Conn
	mu         sync.Mutex
	writeMu    sync.Mutex
	closed     bool
	dialCancel context.CancelFunc
	dialSeq    uint64
	// proto 是本次连接协商到的服务端协议版本：1 = 老服务端（101 没回
	// X-Goremote-Proto），2 = 新服务端。
	proto int
	// aad 表示本次连接协商了 v2 帧 AAD（101 回了 X-Goremote-AAD: 1）。
	aad bool
	// seqEnabled 表示双方都声明了 seqv3 且启用 AAD：隧道帧使用 v3（方向+序号）。
	seqEnabled bool
	// outSeq 只在 c.mu 内递增，保证序号顺序与写出一致。
	outSeq uint64
	// serverCaps 是服务端在 101 里声明的能力位（X-Goremote-Caps）。
	serverCaps []string
	// lastReadDeadline 用于节流刷新读超时（单读循环访问）。
	lastReadDeadline time.Time
	// legacyHandshake 让本连接不带任何握手参数，用来复现「老 agent × 新服务端」。
	// 只有测试会设置它：生产路径永远带 proto/ver/commit。
	legacyHandshake bool
}

// agentCaps 是本 agent 支持的细粒度能力位。
//
// 本阶段为空：还没有任何「按 cap 门控的可选字段」。留着这个变量是为了让发送
// 路径是真的（FormatCaps 会走到），将来加第一个可选字段时只需往这里加一项，
// 不用再改握手代码。
var agentCaps = []string{common.CapTunnelSeqV3, common.CapKeyFresh}

func NewConnector(serverAddr string, tlsEnabled bool, tlsCA string, insecureSkipVerify bool, identity *AgentIdentity) *Connector {
	return &Connector{
		serverAddr:         serverAddr,
		tlsEnabled:         tlsEnabled,
		tlsCA:              tlsCA,
		insecureSkipVerify: insecureSkipVerify,
		identity:           identity,
	}
}

func (c *Connector) Connect() error {
	scheme := "ws"
	if c.tlsEnabled {
		scheme = "wss"
	}
	// 握手参数：proto 是行为位，ver/commit 是元数据，caps 是可选特性。
	// 老服务端忽略整个 query（也不回头），新服务端全部可读——这是唯一一条
	// 「老端天然忽略、新端可用、且在第一条 JSON 之前就拿到」的通道，因此
	// 不需要给任何 JSON 消息加字段。
	query := url.Values{}
	query.Set("proto", "2")
	if version := buildinfo.String(); version != buildinfo.Unknown && version != "dev" {
		query.Set("ver", version)
	}
	if commit := buildinfo.Commit(); commit != "dev" {
		query.Set("commit", commit)
	}
	if caps := common.FormatCaps(agentCaps); caps != "" {
		query.Set("caps", caps)
	}
	if c.legacyHandshake {
		// 复现老 agent：什么参数都不带。用于兼容矩阵里「老 agent × 新服务端」。
		query = url.Values{}
	}
	u := url.URL{Scheme: scheme, Host: c.serverAddr, Path: "/ws", RawQuery: query.Encode()}

	slog.Info("connecting to server", "addr", c.serverAddr)

	dialer := websocket.Dialer{
		ReadBufferSize:   common.WebSocketBufferSize,
		WriteBufferSize:  common.WebSocketBufferSize,
		HandshakeTimeout: 10 * time.Second,
	}

	if c.tlsEnabled {
		tlsConfig, err := c.buildTLSConfig()
		if err != nil {
			return err
		}
		dialer.TLSClientConfig = tlsConfig
	}

	ctx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	if c.closed {
		// 允许 Stop 后再次 Connect（测试会复用 Connector）：关闭标志只对
		// 当前连接周期生效，这里重置并创建新取消函数。
		c.closed = false
	}
	c.dialSeq++
	seq := c.dialSeq
	c.dialCancel = cancel
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.dialSeq == seq && c.dialCancel != nil {
			c.dialCancel = nil
		}
		c.mu.Unlock()
		cancel()
	}()

	conn, resp, err := dialer.DialContext(ctx, u.String(), nil)
	if err != nil {
		return fmt.Errorf("failed to dial: %w", err)
	}
	conn.SetReadLimit(common.MaxWebSocketMessageSize)

	proto := 1
	aad := false
	seqEnabled := false
	var serverCaps []string
	if resp != nil {
		proto = parseServerProto(resp.Header.Get("X-Goremote-Proto"))
		aad = resp.Header.Get("X-Goremote-AAD") == "1"
		serverCaps = common.ParseCaps(resp.Header.Get("X-Goremote-Caps"))
		seqEnabled = aad && common.HasCap(serverCaps, common.CapTunnelSeqV3)
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return fmt.Errorf("connector closed during dial")
	}
	c.proto = proto
	c.aad = aad
	c.seqEnabled = seqEnabled
	c.serverCaps = serverCaps
	c.conn = conn
	c.closed = false
	c.lastReadDeadline = time.Time{}
	c.mu.Unlock()

	c.writeMu.Lock()
	c.outSeq = 0
	c.writeMu.Unlock()

	conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(pongWait))
	})

	slog.Info("connected to server", "addr", c.serverAddr)
	return nil
}

// ServerProto 返回本次连接协商到的服务端协议版本（1 = 未协商）。
func (c *Connector) ServerProto() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.proto < 1 {
		return 1
	}
	return c.proto
}

// AADEnabled 返回本次连接是否协商了 v2 帧 AAD。
func (c *Connector) AADEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.aad
}

// SeqEnabled 返回本次连接是否协商了带方向/序号的 v3 数据帧。
func (c *Connector) SeqEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seqEnabled
}

// FreshRequired 返回服务端是否声明了带时间戳的 register_ok/update 签名。
func (c *Connector) FreshRequired() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return common.HasCap(c.serverCaps, common.CapKeyFresh)
}

// ServerCaps 返回服务端声明的能力位（老服务端不声明，返回空）。
func (c *Connector) ServerCaps() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.serverCaps...)
}

// parseServerProto 解析 101 响应里的 X-Goremote-Proto；缺省或非法按 1 处理。
func parseServerProto(raw string) int {
	version, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || version < 2 {
		return 1
	}
	return 2
}

func (c *Connector) buildTLSConfig() (*tls.Config, error) {
	cfg := common.SecureTLSConfig()
	if c.insecureSkipVerify {
		slog.Warn("TLS certificate verification is disabled; the connection is vulnerable to man-in-the-middle attacks")
		cfg.InsecureSkipVerify = true
		return cfg, nil
	}
	if c.tlsCA == "" {
		return cfg, nil
	}

	caCertPEM, err := os.ReadFile(c.tlsCA)
	if err != nil {
		return nil, fmt.Errorf("failed to read TLS CA certificate %q: %w", c.tlsCA, err)
	}

	rootCAs, err := x509.SystemCertPool()
	if err != nil || rootCAs == nil {
		rootCAs = x509.NewCertPool()
	}

	if ok := rootCAs.AppendCertsFromPEM(caCertPEM); !ok {
		return nil, fmt.Errorf("failed to parse TLS CA certificate %q", c.tlsCA)
	}

	cfg.RootCAs = rootCAs
	return cfg, nil
}

func (c *Connector) Close() error {
	c.mu.Lock()
	c.closed = true
	conn := c.conn
	c.conn = nil
	cancel := c.dialCancel
	c.dialCancel = nil
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (c *Connector) currentConn() *websocket.Conn {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	return conn
}

func (c *Connector) Send(msg *common.Message) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	conn := c.currentConn()
	if conn == nil {
		return fmt.Errorf("not connected")
	}

	_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
	defer conn.SetWriteDeadline(time.Time{})
	return conn.WriteJSON(msg)
}

func (c *Connector) SendBinary(data []byte) error {
	return c.SendTunnelFrame(func(uint64, bool) ([]byte, error) { return data, nil })
}

// SendTunnelFrame 在同一把写锁内完成序号分配、帧编码（含加密）与写出，
// 保证 v3 帧序号顺序与 WS 写出顺序一致。写锁不覆盖 mu：Close 永远能立刻
// 关闭底层连接打断写超时。
func (c *Connector) SendTunnelFrame(encode func(seq uint64, seqEnabled bool) ([]byte, error)) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	conn := c.currentConn()
	if conn == nil {
		return fmt.Errorf("not connected")
	}
	seqEnabled := c.SeqEnabled()
	var seq uint64
	if seqEnabled {
		c.outSeq++
		seq = c.outSeq
	}
	frame, err := encode(seq, seqEnabled)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
	defer conn.SetWriteDeadline(time.Time{})
	return conn.WriteMessage(websocket.BinaryMessage, frame)
}

func (c *Connector) Receive() (*common.Message, error) {
	conn := c.currentConn()
	if conn == nil {
		return nil, fmt.Errorf("not connected")
	}

	now := time.Now()
	if c.lastReadDeadline.IsZero() || now.Sub(c.lastReadDeadline) >= pongWait/4 {
		_ = conn.SetReadDeadline(now.Add(pongWait))
		c.lastReadDeadline = now
	}
	messageType, data, err := common.ReadWSMessage(conn)
	if err != nil {
		return nil, err
	}

	switch messageType {
	case websocket.TextMessage:
		msg := &common.Message{}
		if err := common.DecodeStrictJSON(data, msg); err != nil {
			return nil, err
		}
		return msg, nil
	case websocket.BinaryMessage:
		payload, err := common.DecodeBinaryTunnelDataFrame(data)
		if err != nil {
			return nil, err
		}
		return &common.Message{Type: "tunnel_data_bin", BinaryData: payload}, nil
	default:
		return nil, fmt.Errorf("unsupported websocket message type: %d", messageType)
	}
}

func (c *Connector) RegisterNew(hostname, osName string) error {
	if c.identity == nil {
		return fmt.Errorf("agent identity is not initialized")
	}
	// 与服务端校验前一致：签名与实际发送的字段都必须用 trim 后的值。
	hostname = strings.TrimSpace(hostname)
	osName = strings.TrimSpace(osName)
	privKey, err := c.identity.GetSignPrivKey()
	if err != nil {
		return fmt.Errorf("get sign privkey: %w", err)
	}
	timestamp := time.Now().UnixNano()
	signature := common.SignDeviceRegistration(
		privKey,
		c.identity.DeviceSignPubkey,
		c.identity.DeviceDHPubkey,
		hostname,
		osName,
		timestamp,
	)
	payload := common.RegisterPayload{
		DevicePubkey:   c.identity.DeviceSignPubkey,
		DeviceDHPubkey: c.identity.DeviceDHPubkey,
		Hostname:       hostname,
		OS:             osName,
		Timestamp:      timestamp,
		Signature:      common.EncodeBytes(signature),
	}
	payloadJSON, _ := json.Marshal(payload)

	return c.Send(&common.Message{
		Type:    "register",
		Payload: payloadJSON,
	})
}

func (c *Connector) RegisterReauth(clientID string, timestamp int64, hostname, osName string) error {
	payload, err := c.buildRegisterReauthPayload(clientID, timestamp, hostname, osName)
	if err != nil {
		return err
	}
	payloadJSON, _ := json.Marshal(payload)

	return c.Send(&common.Message{
		Type:    "register",
		Payload: payloadJSON,
	})
}

func (c *Connector) buildRegisterReauthPayload(clientID string, timestamp int64, hostname, osName string) (common.RegisterPayload, error) {
	if c.identity == nil {
		return common.RegisterPayload{}, fmt.Errorf("agent identity is not initialized")
	}
	privKey, err := c.identity.GetSignPrivKey()
	if err != nil {
		return common.RegisterPayload{}, fmt.Errorf("get sign privkey: %w", err)
	}

	signature, err := common.SignTimestamp(privKey, clientID, timestamp)
	if err != nil {
		return common.RegisterPayload{}, fmt.Errorf("sign timestamp: %w", err)
	}

	return common.RegisterPayload{
		ReAuth:         true,
		ClientID:       clientID,
		DevicePubkey:   c.identity.DeviceSignPubkey,
		DeviceDHPubkey: c.identity.DeviceDHPubkey,
		Timestamp:      timestamp,
		Signature:      common.EncodeBytes(signature),
		Hostname:       hostname,
		OS:             osName,
	}, nil
}

func (c *Connector) SendPing() error {
	return c.Send(&common.Message{Type: "ping"})
}
