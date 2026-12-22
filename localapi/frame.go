package localapi

import (
	"encoding/binary"
	"fmt"
	"io"
	"unicode/utf8"
)

// ReadFrame reads a single length-prefixed UTF-8 frame from r, enforcing
// 0 < length <= maxBytes before allocating the body buffer.
func ReadFrame(r io.Reader, maxBytes uint32) ([]byte, error) {
	var hdr [FrameHeaderBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, newCodeError(ErrInvalidRequest, fmt.Sprintf("read frame header: %v", err))
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, newCodeError(ErrInvalidRequest, "zero-length frame")
	}
	if n > maxBytes {
		return nil, newPayloadTooLargeError(int(maxBytes), fmt.Sprintf("frame length %d exceeds max %d", n, maxBytes))
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, newCodeError(ErrInvalidRequest, fmt.Sprintf("read frame body: %v", err))
	}
	if !utf8.Valid(body) {
		return nil, newCodeError(ErrInvalidRequest, "frame body is not valid UTF-8")
	}
	return body, nil
}

// EncodeFrame validates body and wraps it in a 4-byte big-endian length prefix.
func EncodeFrame(body []byte, maxBytes uint32) ([]byte, error) {
	if len(body) == 0 {
		return nil, newCodeError(ErrInvalidRequest, "zero-length frame")
	}
	if uint64(len(body)) > uint64(maxBytes) {
		return nil, newPayloadTooLargeError(int(maxBytes), fmt.Sprintf("frame length %d exceeds max %d", len(body), maxBytes))
	}
	if !utf8.Valid(body) {
		return nil, newCodeError(ErrInvalidRequest, "frame body is not valid UTF-8")
	}
	out := make([]byte, FrameHeaderBytes+len(body))
	binary.BigEndian.PutUint32(out[:FrameHeaderBytes], uint32(len(body))) // #nosec G115 -- bounded by maxBytes (uint32)
	copy(out[FrameHeaderBytes:], body)
	return out, nil
}

// WriteFrame encodes body and writes the complete frame to w.
func WriteFrame(w io.Writer, body []byte, maxBytes uint32) error {
	frame, err := EncodeFrame(body, maxBytes)
	if err != nil {
		return err
	}
	n, err := w.Write(frame)
	if err == nil && n < len(frame) {
		return io.ErrShortWrite
	}
	return err
}
