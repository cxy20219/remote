package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"goremote/internal/common"
)

const (
	localConnQueueSize  = 32
	localQueueWaitLimit = 2 * time.Second
	// 单本地连接的待写字节预算（避免 32 槽 × 256KB 帧放大内存）。
	localConnQueueMaxBytes = 1 << 20
	localDialTimeout       = 10 * time.Second
	localWriteTimeout      = 30 * time.Second
)

// 本地连接读缓冲 64KB（协议允许最大 256KB）：小帧降低共享 WS 上的队头延迟，
// 也把每活跃连接的常驻缓冲从 256KB 降到 64KB。
const agentLocalReadBufSize = 64 * 1024

var agentBufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, agentLocalReadBufSize)
		return &b
	},
}

// Tunnel tracks agent-side tunnel metadata.
type Tunnel struct {
	TunnelID  string
	LocalAddr string
	LocalPort int
	Protocol  string
}

type tunnelChunk struct {
	data []byte
	eof  bool
}

// localConn owns one proxied local service connection. Frames are queued by
// the WebSocket receive loop and written in order by a dedicated goroutine, so
// a slow local service cannot block other tunnels.
type localConn struct {
	connID   string
	tunnelID string

	queue   chan tunnelChunk
	done    chan struct{}
	spaceCh chan struct{}
	// pendingBytes 是队列内待写字节数，与槽数一起限制内存放大。
	pendingBytes atomic.Int64

	closeOnce    sync.Once
	connMu       sync.Mutex
	conn         net.Conn
	serverClosed atomic.Bool
}

func newLocalConn(connID, tunnelID string) *localConn {
	return &localConn{
		connID:   connID,
		tunnelID: tunnelID,
		queue:    make(chan tunnelChunk, localConnQueueSize),
		done:     make(chan struct{}),
		spaceCh:  make(chan struct{}, 1),
	}
}

func (lc *localConn) tryPush(chunk tunnelChunk) bool {
	select {
	case <-lc.done:
		return false
	default:
	}
	size := int64(len(chunk.data))
	if lc.pendingBytes.Load()+size > localConnQueueMaxBytes && lc.pendingBytes.Load() > 0 {
		return false
	}
	select {
	case <-lc.done:
		return false
	case lc.queue <- chunk:
		lc.pendingBytes.Add(size)
		return true
	default:
		return false
	}
}

func (lc *localConn) signalSpace() {
	select {
	case lc.spaceCh <- struct{}{}:
	default:
	}
}

func (lc *localConn) push(chunk tunnelChunk) bool {
	if lc.tryPush(chunk) {
		return true
	}
	// Absorb short bursts, then apply bounded backpressure to the WebSocket
	// rather than corrupting a live TCP stream.
	timer := time.NewTimer(localQueueWaitLimit)
	defer timer.Stop()
	for {
		select {
		case <-lc.done:
			return false
		case <-lc.spaceCh:
			if lc.tryPush(chunk) {
				return true
			}
		case <-timer.C:
			return false
		}
	}
}

func (lc *localConn) setConn(conn net.Conn) {
	lc.connMu.Lock()
	lc.conn = conn
	lc.connMu.Unlock()
}

func (lc *localConn) currentConn() net.Conn {
	lc.connMu.Lock()
	defer lc.connMu.Unlock()
	return lc.conn
}

func (lc *localConn) stop() {
	lc.closeOnce.Do(func() {
		close(lc.done)
		if conn := lc.currentConn(); conn != nil {
			_ = conn.Close()
		}
	})
}

// TunnelManager manages local tunnel state on the agent.
type TunnelManager struct {
	mu         sync.RWMutex
	tunnels    map[string]*Tunnel
	localConns map[string]*localConn
	agent      *Agent
}

func localServiceAddr(host string, port int) string {
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

// NewTunnelManager creates a new TunnelManager.
func NewTunnelManager(agent *Agent) *TunnelManager {
	return &TunnelManager{
		tunnels:    make(map[string]*Tunnel),
		localConns: make(map[string]*localConn),
		agent:      agent,
	}
}

// CreateTunnel stores tunnel metadata.
func (tm *TunnelManager) CreateTunnel(tunnelID, localAddr string, localPort int, protocol string) {
	tm.mu.Lock()
	oldTunnelConns := tm.detachTunnelConnsLocked(tunnelID)
	tm.tunnels[tunnelID] = &Tunnel{
		TunnelID:  tunnelID,
		LocalAddr: localAddr,
		LocalPort: localPort,
		Protocol:  protocol,
	}
	tm.mu.Unlock()

	for _, lc := range oldTunnelConns {
		lc.stop()
	}

	slog.Info("tunnel created",
		"tunnel_id", tunnelID,
		"local_addr", localAddr,
		"local_port", localPort)
}

// Cleanup closes all tunnels and local connections. Call on reconnect.
func (tm *TunnelManager) Cleanup() {
	tm.mu.Lock()
	conns := make([]*localConn, 0, len(tm.localConns))
	for connID, lc := range tm.localConns {
		conns = append(conns, lc)
		delete(tm.localConns, connID)
	}
	tm.tunnels = make(map[string]*Tunnel)
	tm.mu.Unlock()

	for _, lc := range conns {
		lc.stop()
	}
	slog.Info("tunnel manager cleaned up", "connections", len(conns))
}

// CloseTunnel removes a tunnel and closes any related local connections.
func (tm *TunnelManager) CloseTunnel(tunnelID string) error {
	tm.mu.Lock()
	if _, ok := tm.tunnels[tunnelID]; !ok {
		tm.mu.Unlock()
		return fmt.Errorf("tunnel not found: %s", tunnelID)
	}
	conns := tm.detachTunnelConnsLocked(tunnelID)
	delete(tm.tunnels, tunnelID)
	tm.mu.Unlock()

	for _, lc := range conns {
		lc.stop()
	}
	slog.Info("tunnel closed", "tunnel_id", tunnelID)
	return nil
}

// detachTunnelConnsLocked removes all local connections of a tunnel from the
// map. The caller must hold tm.mu.
func (tm *TunnelManager) detachTunnelConnsLocked(tunnelID string) []*localConn {
	conns := make([]*localConn, 0)
	for connID, lc := range tm.localConns {
		if lc.tunnelID == tunnelID {
			conns = append(conns, lc)
			delete(tm.localConns, connID)
		}
	}
	return conns
}

// Dispatch queues one tunnel data frame for the local connection. It blocks
// only when the per-connection queue is full, for a bounded time.
func (tm *TunnelManager) Dispatch(connID, tunnelID string, data []byte, isEOF bool) {
	lc, err := tm.getOrCreateLocalConn(connID, tunnelID)
	if err != nil {
		tm.SendError(tunnelID, connID, err.Error())
		if isEOF {
			tm.CloseLocalConn(connID)
		}
		return
	}

	if !lc.push(tunnelChunk{data: data, eof: isEOF}) {
		slog.Warn("local connection queue stalled, closing connection",
			"conn_id", connID, "tunnel_id", tunnelID)
		tm.CloseLocalConn(connID)
		if !isEOF {
			tm.SendError(tunnelID, connID, "local connection queue overflow")
		}
	}
}

func (tm *TunnelManager) getOrCreateLocalConn(connID, tunnelID string) (*localConn, error) {
	// 快路径只取 RLock：绝大多数帧发往已存在的本地连接，不该让全局写锁
	// 串行化所有隧道的入站分发。
	tm.mu.RLock()
	if lc, ok := tm.localConns[connID]; ok {
		tm.mu.RUnlock()
		return lc, nil
	}
	tm.mu.RUnlock()

	tm.mu.Lock()
	defer tm.mu.Unlock()
	if lc, ok := tm.localConns[connID]; ok {
		return lc, nil
	}
	tunnel, ok := tm.tunnels[tunnelID]
	if !ok {
		return nil, fmt.Errorf("tunnel not found: %s", tunnelID)
	}
	lc := newLocalConn(connID, tunnelID)
	tm.localConns[connID] = lc
	localAddr, localPort, protocol := tunnel.LocalAddr, tunnel.LocalPort, tunnel.Protocol
	go tm.runLocalConn(lc, localAddr, localPort, protocol)
	return lc, nil
}

func (tm *TunnelManager) runLocalConn(lc *localConn, localAddr string, localPort int, protocol string) {
	defer tm.removeLocalConn(lc)

	addr := localServiceAddr(localAddr, localPort)
	conn, err := net.DialTimeout(protocol, addr, localDialTimeout)
	if err != nil {
		tm.SendError(lc.tunnelID, lc.connID, fmt.Sprintf("failed to connect to local service: %v", err))
		return
	}
	common.TuneTCPConn(conn)
	lc.setConn(conn)

	select {
	case <-lc.done:
		_ = conn.Close()
		return
	default:
	}

	go tm.readFromLocal(lc, conn)
	slog.Debug("local connection established",
		"conn_id", lc.connID,
		"tunnel_id", lc.tunnelID,
		"local_addr", addr)

	for {
		select {
		case <-lc.done:
			return
		case chunk := <-lc.queue:
			lc.pendingBytes.Add(-int64(len(chunk.data)))
			lc.signalSpace()
			if len(chunk.data) > 0 {
				conn.SetWriteDeadline(time.Now().Add(localWriteTimeout))
				err := writeFull(conn, chunk.data)
				conn.SetWriteDeadline(time.Time{})
				if err != nil {
					slog.Debug("local connection write failed", "conn_id", lc.connID, "error", err)
					tm.SendError(lc.tunnelID, lc.connID, err.Error())
					return
				}
			}
			if chunk.eof {
				lc.serverClosed.Store(true)
				return
			}
		}
	}
}

func (tm *TunnelManager) readFromLocal(lc *localConn, conn net.Conn) {
	bufPtr := agentBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer agentBufPool.Put(bufPtr)

	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if forwardErr := tm.forwardLocalData(lc.connID, lc.tunnelID, buf[:n]); forwardErr != nil {
				slog.Warn("failed to send response to server",
					"conn_id", lc.connID,
					"error", forwardErr)
				break
			}
		}
		if err != nil {
			if err != io.EOF && !errors.Is(err, net.ErrClosed) {
				slog.Warn("local conn read error", "conn_id", lc.connID, "error", err)
			} else {
				slog.Debug("local conn closed", "conn_id", lc.connID, "error", err)
			}
			break
		}
	}

	// When the server closed its side first, echoing EOF is pointless noise.
	if !lc.serverClosed.Load() {
		if err := tm.sendLocalEOF(lc.connID, lc.tunnelID); err != nil {
			slog.Debug("failed to send tunnel EOF", "conn_id", lc.connID, "error", err)
		}
	}
	tm.removeLocalConn(lc)
}

func (tm *TunnelManager) forwardLocalData(connID, tunnelID string, data []byte) error {
	tm.mu.RLock()
	if _, ok := tm.tunnels[tunnelID]; !ok {
		tm.mu.RUnlock()
		return fmt.Errorf("tunnel not found: %s", tunnelID)
	}
	tm.mu.RUnlock()

	return tm.agent.connector.SendTunnelFrame(func(seq uint64, seqEnabled bool) ([]byte, error) {
		return tm.agent.encodeTunnelFrameV3(tunnelID, connID, data, false, seq, seqEnabled)
	})
}

func (tm *TunnelManager) sendLocalEOF(connID, tunnelID string) error {
	return tm.agent.connector.SendTunnelFrame(func(seq uint64, seqEnabled bool) ([]byte, error) {
		return tm.agent.encodeTunnelFrameV3(tunnelID, connID, nil, true, seq, seqEnabled)
	})
}

// CloseLocalConn closes a proxied local connection by connID.
func (tm *TunnelManager) CloseLocalConn(connID string) {
	tm.mu.Lock()
	lc := tm.localConns[connID]
	delete(tm.localConns, connID)
	tm.mu.Unlock()

	if lc != nil {
		lc.stop()
	}
}

func (tm *TunnelManager) removeLocalConn(lc *localConn) {
	tm.mu.Lock()
	if tm.localConns[lc.connID] == lc {
		delete(tm.localConns, lc.connID)
	}
	tm.mu.Unlock()
	lc.stop()
}

// SendError forwards a tunnel error to the server.
func (tm *TunnelManager) SendError(tunnelID, connID, errMsg string) {
	payload := common.TunnelErrorPayload{
		TunnelID: tunnelID,
		ConnID:   connID,
		Error:    errMsg,
	}
	payloadJSON, _ := json.Marshal(payload)
	if err := tm.agent.connector.Send(&common.Message{
		Type:    "tunnel_error",
		Payload: payloadJSON,
	}); err != nil {
		slog.Warn("failed to send tunnel error to server", "tunnel_id", tunnelID, "conn_id", connID, "error", err)
	}
}

// encodeTunnelFrame encrypts (when enabled) and encodes one v1/v2 tunnel frame
// (kept for tests / non-seq callers).
func (a *Agent) encodeTunnelFrame(tunnelID, connID string, data []byte, isEOF bool) ([]byte, error) {
	return a.encodeTunnelFrameV3(tunnelID, connID, data, isEOF, 0, false)
}

// encodeTunnelFrameV3 在 seqEnabled 时使用 v3 帧（方向=agent→server + 单调序号），
// 与 AAD 一起认证，防重放与跨方向反射。
func (a *Agent) encodeTunnelFrameV3(tunnelID, connID string, data []byte, isEOF bool, seq uint64, seqEnabled bool) ([]byte, error) {
	if !a.isEncryptionEnabled() {
		return common.EncodeBinaryTunnelDataFrame(tunnelID, connID, data, isEOF)
	}
	ctx := a.contextForEncryption(a.GetClientID())
	if ctx == nil {
		return nil, fmt.Errorf("encryption key is not available for client %s", a.GetClientID())
	}

	version := byte(common.TunnelFrameVersionLegacy)
	if a.aadEnabled() {
		version = common.TunnelFrameVersionAAD
		if seqEnabled && seq > 0 {
			version = common.TunnelFrameVersionAADSeq
		}
	}
	var frame, payload []byte
	var err error
	if version == common.TunnelFrameVersionAADSeq {
		frame, payload, err = common.NewBinaryTunnelDataFrameV3(tunnelID, connID, len(data)+common.TunnelEncryptionOverhead, isEOF, seq, common.TunnelFrameDirectionAgentToServer)
	} else {
		frame, payload, err = common.NewBinaryTunnelDataFrameVersion(tunnelID, connID, len(data)+common.TunnelEncryptionOverhead, isEOF, version)
	}
	if err != nil {
		return nil, err
	}
	var encrypted []byte
	if version == common.TunnelFrameVersionLegacy {
		encrypted, err = ctx.EncryptTo(payload, data)
	} else {
		encrypted, err = ctx.EncryptToAAD(payload, data, frame)
	}
	if err != nil {
		return nil, fmt.Errorf("encrypt failed: %w", err)
	}
	return frame[:len(frame)+len(encrypted)], nil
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
