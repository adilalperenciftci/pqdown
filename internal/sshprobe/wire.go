// Package sshprobe speaks the unencrypted part of the SSH transport protocol:
// version exchange, KEXINIT, and one key exchange round. It stops before
// NEWKEYS and never authenticates as a user.
package sshprobe

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
)

const (
	msgDisconnect = 1
	msgIgnore     = 2
	msgDebug      = 4
	msgKexInit    = 20
	msgKexECDH    = 30
	msgKexReply   = 31

	maxPacket     = 256 * 1024
	maxBannerLine = 255
	maxPreBanner  = 32
)

// Disconnect is an SSH_MSG_DISCONNECT sent by the peer.
type Disconnect struct {
	Reason  uint32
	Message string
}

func (d *Disconnect) Error() string {
	return fmt.Sprintf("SSH disconnect reason=%d %q", d.Reason, d.Message)
}

func readBanner(r *bufio.Reader) (string, error) {
	for i := 0; i < maxPreBanner; i++ {
		line, err := readLine(r)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				return "", fmt.Errorf("unsupported SSH protocol version in %q", line)
			}
			return line, nil
		}
	}
	return "", errors.New("no SSH identification string")
}

func readLine(r *bufio.Reader) (string, error) {
	var b []byte
	for len(b) <= maxBannerLine {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimSuffix(string(b), "\r"), nil
		}
		b = append(b, c)
	}
	return "", errors.New("identification line too long")
}

func writePacket(w io.Writer, payload []byte) error {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	out := make([]byte, 5+len(payload)+pad)
	binary.BigEndian.PutUint32(out, uint32(1+len(payload)+pad))
	out[4] = byte(pad)
	copy(out[5:], payload)
	if _, err := rand.Read(out[5+len(payload):]); err != nil {
		return err
	}
	_, err := w.Write(out)
	return err
}

// readPacket returns the next payload, skipping IGNORE and DEBUG messages.
func readPacket(r io.Reader) ([]byte, error) {
	for {
		var head [5]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return nil, err
		}
		n := binary.BigEndian.Uint32(head[:4])
		pad := int(head[4])
		if n < 6 || n > maxPacket || pad < 4 || pad > int(n)-2 {
			return nil, fmt.Errorf("invalid SSH packet length=%d padding=%d", n, pad)
		}
		body := make([]byte, n-1)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		payload := body[:len(body)-pad]
		if len(payload) == 0 {
			return nil, errors.New("empty SSH payload")
		}
		switch payload[0] {
		case msgIgnore, msgDebug:
			continue
		case msgDisconnect:
			p := parser{b: payload[1:]}
			d := &Disconnect{Reason: p.u32(), Message: string(p.str())}
			if p.err != nil {
				return nil, errors.New("malformed SSH disconnect")
			}
			return nil, d
		}
		return payload, nil
	}
}

type parser struct {
	b   []byte
	err error
}

func (p *parser) take(n int) []byte {
	if p.err != nil {
		return nil
	}
	if n < 0 || n > len(p.b) {
		p.err = errors.New("truncated SSH field")
		return nil
	}
	out := p.b[:n]
	p.b = p.b[n:]
	return out
}

func (p *parser) u32() uint32 {
	b := p.take(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (p *parser) str() []byte {
	n := p.u32()
	if n > maxPacket {
		p.err = errors.New("oversized SSH string")
		return nil
	}
	return p.take(int(n))
}

func (p *parser) nameList() []string {
	s := p.str()
	if len(s) == 0 {
		return nil
	}
	return strings.Split(string(s), ",")
}

func appendString(dst, s []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

// appendMpint encodes a non-negative big-endian integer as an SSH mpint.
func appendMpint(dst, v []byte) []byte {
	b := new(big.Int).SetBytes(v).Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return appendString(dst, b)
}

// KexInit is the algorithm inventory from an SSH_MSG_KEXINIT.
type KexInit struct {
	Kex      []string
	HostKey  []string
	CipherCS []string
	CipherSC []string
	MACCS    []string
	MACSC    []string
	Follows  bool
	Raw      []byte
}

func parseKexInit(payload []byte) (KexInit, error) {
	if len(payload) < 17 || payload[0] != msgKexInit {
		return KexInit{}, errors.New("expected SSH_MSG_KEXINIT")
	}
	p := parser{b: payload[17:]}
	k := KexInit{Raw: payload}
	k.Kex = p.nameList()
	k.HostKey = p.nameList()
	k.CipherCS = p.nameList()
	k.CipherSC = p.nameList()
	k.MACCS = p.nameList()
	k.MACSC = p.nameList()
	p.nameList()
	p.nameList()
	p.nameList()
	p.nameList()
	follows := p.take(1)
	p.u32()
	if p.err != nil {
		return KexInit{}, errors.New("malformed SSH_MSG_KEXINIT")
	}
	k.Follows = follows[0] != 0
	return k, nil
}

func buildKexInit(kex, hostKey []string) ([]byte, error) {
	out := make([]byte, 17, 512)
	out[0] = msgKexInit
	if _, err := rand.Read(out[1:17]); err != nil {
		return nil, err
	}
	ciphers := "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
	macs := "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512"
	for _, list := range []string{strings.Join(kex, ","), strings.Join(hostKey, ","), ciphers, ciphers, macs, macs, "none", "none", "", ""} {
		out = appendString(out, []byte(list))
	}
	out = append(out, 0)
	return binary.BigEndian.AppendUint32(out, 0), nil
}
