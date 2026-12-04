package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const MaxRecord = 16384 + 256
const MaxHandshake = 1 << 20

type Cursor struct {
	b  []byte
	at int
}

func NewCursor(b []byte) *Cursor { return &Cursor{b: b} }
func (c *Cursor) Remaining() int { return len(c.b) - c.at }
func (c *Cursor) End() error {
	if c.Remaining() != 0 {
		return fmt.Errorf("%d trailing bytes", c.Remaining())
	}
	return nil
}
func (c *Cursor) Bytes(n int) ([]byte, error) {
	if n < 0 || n > c.Remaining() {
		return nil, errors.New("truncated TLS field")
	}
	b := c.b[c.at : c.at+n]
	c.at += n
	return b, nil
}
func (c *Cursor) U8() (byte, error) {
	b, e := c.Bytes(1)
	if e != nil {
		return 0, e
	}
	return b[0], nil
}
func (c *Cursor) U16() (uint16, error) {
	b, e := c.Bytes(2)
	if e != nil {
		return 0, e
	}
	return binary.BigEndian.Uint16(b), nil
}
func (c *Cursor) U32() (uint32, error) {
	b, e := c.Bytes(4)
	if e != nil {
		return 0, e
	}
	return binary.BigEndian.Uint32(b), nil
}
func (c *Cursor) U24() (int, error) {
	b, e := c.Bytes(3)
	if e != nil {
		return 0, e
	}
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2]), nil
}
func (c *Cursor) Vec8() ([]byte, error) {
	n, e := c.U8()
	if e != nil {
		return nil, e
	}
	return c.Bytes(int(n))
}
func (c *Cursor) Vec16() ([]byte, error) {
	n, e := c.U16()
	if e != nil {
		return nil, e
	}
	return c.Bytes(int(n))
}
func (c *Cursor) Vec24() ([]byte, error) {
	n, e := c.U24()
	if e != nil {
		return nil, e
	}
	return c.Bytes(n)
}

func Put16(dst []byte, n uint16) []byte { return append(dst, byte(n>>8), byte(n)) }
func Put32(dst []byte, n uint32) []byte {
	return append(dst, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}
func Put24(dst []byte, n int) []byte { return append(dst, byte(n>>16), byte(n>>8), byte(n)) }
func Vec8(dst, b []byte) ([]byte, error) {
	if len(b) > 255 {
		return nil, errors.New("TLS vector exceeds uint8")
	}
	return append(append(dst, byte(len(b))), b...), nil
}
func Vec16(dst, b []byte) ([]byte, error) {
	if len(b) > 65535 {
		return nil, errors.New("TLS vector exceeds uint16")
	}
	return append(Put16(dst, uint16(len(b))), b...), nil
}
func Vec24(dst, b []byte) ([]byte, error) {
	if len(b) > 0xffffff {
		return nil, errors.New("TLS vector exceeds uint24")
	}
	return append(Put24(dst, len(b)), b...), nil
}

type Extension struct {
	Type uint16
	Data []byte
}

func ParseExtensions(b []byte) ([]Extension, error) {
	c := NewCursor(b)
	out := make([]Extension, 0, 8)
	for c.Remaining() > 0 {
		if len(out) >= 128 {
			return nil, errors.New("too many TLS extensions")
		}
		t, e := c.U16()
		if e != nil {
			return nil, e
		}
		d, e := c.Vec16()
		if e != nil {
			return nil, e
		}
		out = append(out, Extension{t, d})
	}
	return out, nil
}
func MarshalExtensions(ext []Extension) ([]byte, error) {
	if len(ext) > 128 {
		return nil, errors.New("too many TLS extensions")
	}
	var b []byte
	for _, x := range ext {
		b = Put16(b, x.Type)
		var e error
		b, e = Vec16(b, x.Data)
		if e != nil {
			return nil, e
		}
	}
	return b, nil
}
func FindExtension(ext []Extension, typ uint16) ([]byte, bool) {
	for _, x := range ext {
		if x.Type == typ {
			return x.Data, true
		}
	}
	return nil, false
}
func CountExtension(ext []Extension, typ uint16) int {
	n := 0
	for _, x := range ext {
		if x.Type == typ {
			n++
		}
	}
	return n
}

type ClientHello struct {
	LegacyVersion      uint16
	Random             [32]byte
	SessionID          []byte
	CipherSuites       []uint16
	CompressionMethods []byte
	Extensions         []Extension
}

func MarshalClientHello(h ClientHello) ([]byte, error) {
	if len(h.SessionID) > 32 || len(h.CipherSuites) == 0 || len(h.CipherSuites) > 32767 {
		return nil, errors.New("invalid ClientHello vector size")
	}
	b := Put16(nil, h.LegacyVersion)
	b = append(b, h.Random[:]...)
	var e error
	b, e = Vec8(b, h.SessionID)
	if e != nil {
		return nil, e
	}
	var suites []byte
	for _, s := range h.CipherSuites {
		suites = Put16(suites, s)
	}
	b, e = Vec16(b, suites)
	if e != nil {
		return nil, e
	}
	compression := h.CompressionMethods
	if len(compression) == 0 {
		compression = []byte{0}
	}
	b, e = Vec8(b, compression)
	if e != nil {
		return nil, e
	}
	ext, e := MarshalExtensions(h.Extensions)
	if e != nil {
		return nil, e
	}
	return Vec16(b, ext)
}
func ParseClientHello(b []byte) (ClientHello, error) {
	var h ClientHello
	c := NewCursor(b)
	var e error
	h.LegacyVersion, e = c.U16()
	if e != nil {
		return h, e
	}
	r, e := c.Bytes(32)
	if e != nil {
		return h, e
	}
	copy(h.Random[:], r)
	h.SessionID, e = c.Vec8()
	if e != nil {
		return h, e
	}
	if len(h.SessionID) > 32 {
		return h, errors.New("long session id")
	}
	suites, e := c.Vec16()
	if e != nil {
		return h, e
	}
	if len(suites) == 0 || len(suites)%2 != 0 {
		return h, errors.New("invalid cipher suites")
	}
	for i := 0; i < len(suites); i += 2 {
		h.CipherSuites = append(h.CipherSuites, binary.BigEndian.Uint16(suites[i:]))
	}
	h.CompressionMethods, e = c.Vec8()
	if e != nil {
		return h, e
	}
	ext, e := c.Vec16()
	if e != nil {
		return h, e
	}
	h.Extensions, e = ParseExtensions(ext)
	if e != nil {
		return h, e
	}
	return h, c.End()
}

type ServerHello struct {
	LegacyVersion     uint16
	Random            [32]byte
	SessionID         []byte
	CipherSuite       uint16
	CompressionMethod byte
	Extensions        []Extension
}

func MarshalServerHello(h ServerHello) ([]byte, error) {
	if len(h.SessionID) > 32 {
		return nil, errors.New("long session id")
	}
	b := Put16(nil, h.LegacyVersion)
	b = append(b, h.Random[:]...)
	var e error
	b, e = Vec8(b, h.SessionID)
	if e != nil {
		return nil, e
	}
	b = Put16(b, h.CipherSuite)
	b = append(b, h.CompressionMethod)
	ext, e := MarshalExtensions(h.Extensions)
	if e != nil {
		return nil, e
	}
	return Vec16(b, ext)
}
func ParseServerHello(b []byte) (ServerHello, error) {
	var h ServerHello
	c := NewCursor(b)
	var e error
	h.LegacyVersion, e = c.U16()
	if e != nil {
		return h, e
	}
	r, e := c.Bytes(32)
	if e != nil {
		return h, e
	}
	copy(h.Random[:], r)
	h.SessionID, e = c.Vec8()
	if e != nil {
		return h, e
	}
	if len(h.SessionID) > 32 {
		return h, errors.New("long session id")
	}
	h.CipherSuite, e = c.U16()
	if e != nil {
		return h, e
	}
	h.CompressionMethod, e = c.U8()
	if e != nil {
		return h, e
	}
	ext, e := c.Vec16()
	if e != nil {
		return h, e
	}
	h.Extensions, e = ParseExtensions(ext)
	if e != nil {
		return h, e
	}
	return h, c.End()
}

type Record struct {
	Type    byte
	Version uint16
	Payload []byte
}

func ReadRecord(r io.Reader) (Record, error) {
	var rec Record
	var header [5]byte
	if _, e := io.ReadFull(r, header[:]); e != nil {
		return rec, e
	}
	n := int(binary.BigEndian.Uint16(header[3:]))
	if n > MaxRecord {
		return rec, fmt.Errorf("TLS record too large: %d", n)
	}
	rec.Type = header[0]
	rec.Version = binary.BigEndian.Uint16(header[1:])
	rec.Payload = make([]byte, n)
	_, e := io.ReadFull(r, rec.Payload)
	return rec, e
}
func WriteRecord(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > MaxRecord {
		return errors.New("TLS record too large")
	}
	h := []byte{typ, 3, 3, byte(len(payload) >> 8), byte(len(payload))}
	for _, part := range [][]byte{h, payload} {
		for len(part) > 0 {
			n, e := w.Write(part)
			if e != nil {
				return e
			}
			if n == 0 {
				return io.ErrShortWrite
			}
			part = part[n:]
		}
	}
	return nil
}
func MarshalHandshake(typ byte, body []byte) ([]byte, error) {
	if len(body) > MaxHandshake {
		return nil, errors.New("handshake message too large")
	}
	b := []byte{typ}
	b = Put24(b, len(body))
	return append(b, body...), nil
}
func SplitHandshake(b []byte) (typ byte, body, rest []byte, err error) {
	if len(b) < 4 {
		return 0, nil, b, io.ErrUnexpectedEOF
	}
	n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if n > MaxHandshake {
		return 0, nil, b, errors.New("handshake message too large")
	}
	if len(b) < 4+n {
		return 0, nil, b, io.ErrUnexpectedEOF
	}
	return b[0], b[4 : 4+n], b[4+n:], nil
}
