package common

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/gorilla/websocket"
)

// ReadWSMessage 从 WebSocket 读取一条消息，对二进制隧道帧按声明长度做精确
// 定长读取：避免 gorilla ReadMessage 内部的 io.ReadAll 几何扩容与二次拷贝，
// 同时保持与 DecodeBinaryTunnelDataFrame 相同的版本/标志/长度边界校验。
// 返回的二进制 frame 缓冲区所有权归调用方。
func ReadWSMessage(conn *websocket.Conn) (int, []byte, error) {
	messageType, r, err := conn.NextReader()
	if err != nil {
		return 0, nil, err
	}
	switch messageType {
	case websocket.TextMessage:
		data, err := io.ReadAll(r)
		if err != nil {
			return 0, nil, err
		}
		return messageType, data, nil

	case websocket.BinaryMessage:
		var base [binaryTunnelFrameHeaderSize]byte
		if _, err := io.ReadFull(r, base[:]); err != nil {
			return 0, nil, fmt.Errorf("read binary tunnel frame header: %w", err)
		}
		version := base[0]
		headerSize := binaryTunnelFrameHeaderSize
		switch version {
		case TunnelFrameVersionLegacy, TunnelFrameVersionAAD:
		case TunnelFrameVersionAADSeq:
			headerSize = binaryTunnelFrameHeaderSizeV3
		default:
			return 0, nil, fmt.Errorf("unsupported binary tunnel frame version: %d", version)
		}
		if base[1]&^byte(1) != 0 {
			return 0, nil, fmt.Errorf("unsupported binary tunnel frame flags: %d", base[1])
		}
		idLen := uint64(binary.BigEndian.Uint16(base[2:4])) + uint64(binary.BigEndian.Uint16(base[4:6]))
		dataLen := uint64(binary.BigEndian.Uint32(base[6:10]))
		total := uint64(headerSize) + idLen + dataLen
		if total > uint64(MaxWebSocketMessageSize) {
			return 0, nil, fmt.Errorf("binary tunnel frame too large: %d", total)
		}
		frame := make([]byte, int(total))
		copy(frame[:binaryTunnelFrameHeaderSize], base[:])
		if headerSize > binaryTunnelFrameHeaderSize {
			if _, err := io.ReadFull(r, frame[binaryTunnelFrameHeaderSize:headerSize]); err != nil {
				return 0, nil, fmt.Errorf("read binary v3 tunnel frame header: %w", err)
			}
		}
		if total > uint64(headerSize) {
			if _, err := io.ReadFull(r, frame[headerSize:]); err != nil {
				return 0, nil, fmt.Errorf("read binary tunnel frame body: %w", err)
			}
		}
		// 声明的长度必须恰好等于消息长度：多出来的字节说明帧长度被篡改/错位。
		var extra [1]byte
		if n, err := r.Read(extra[:]); n > 0 {
			return 0, nil, fmt.Errorf("binary tunnel frame has %d trailing bytes", n)
		} else if err != nil && err != io.EOF {
			return 0, nil, err
		}
		return messageType, frame, nil

	default:
		return messageType, nil, nil
	}
}
