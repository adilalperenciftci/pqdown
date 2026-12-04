package handshake

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"

	"github.com/adilalperenciftci/pqdown/internal/wire"
)

type suite struct {
	id     uint16
	keyLen int
	hash   func() hash.Hash
}

func selectSuite(id uint16) (suite, error) {
	switch id {
	case 0x1301:
		return suite{id, 16, sha256.New}, nil
	case 0x1302:
		return suite{id, 32, sha512.New384}, nil
	default:
		return suite{}, errors.New("unsupported TLS 1.3 cipher suite")
	}
}

func digest(s suite, b []byte) []byte { h := s.hash(); h.Write(b); return h.Sum(nil) }

func extract(s suite, salt, ikm []byte) ([]byte, error) {
	if salt == nil {
		salt = make([]byte, s.hash().Size())
	}
	if ikm == nil {
		ikm = make([]byte, s.hash().Size())
	}
	return hkdf.Extract(s.hash, ikm, salt)
}

func expandLabel(s suite, secret []byte, label string, context []byte, size int) ([]byte, error) {
	full := "tls13 " + label
	info := wire.Put16(nil, uint16(size))
	var err error
	info, err = wire.Vec8(info, []byte(full))
	if err != nil {
		return nil, err
	}
	info, err = wire.Vec8(info, context)
	if err != nil {
		return nil, err
	}
	return hkdf.Expand(s.hash, secret, string(info), size)
}

func deriveSecret(s suite, secret []byte, label string, transcript []byte) ([]byte, error) {
	return expandLabel(s, secret, label, digest(s, transcript), s.hash().Size())
}

func handshakeSecrets(s suite, psk, shared, transcript []byte) (client, server, master []byte, err error) {
	early, e := extract(s, nil, psk)
	if e != nil {
		return nil, nil, nil, e
	}
	derived, e := deriveSecret(s, early, "derived", nil)
	if e != nil {
		return nil, nil, nil, e
	}
	hs, e := extract(s, derived, shared)
	if e != nil {
		return nil, nil, nil, e
	}
	client, e = deriveSecret(s, hs, "c hs traffic", transcript)
	if e != nil {
		return nil, nil, nil, e
	}
	server, e = deriveSecret(s, hs, "s hs traffic", transcript)
	if e != nil {
		return nil, nil, nil, e
	}
	derived, e = deriveSecret(s, hs, "derived", nil)
	if e != nil {
		return nil, nil, nil, e
	}
	master, e = extract(s, derived, nil)
	return client, server, master, e
}

func finishedMAC(s suite, traffic, transcript []byte) ([]byte, error) {
	key, err := expandLabel(s, traffic, "finished", nil, s.hash().Size())
	if err != nil {
		return nil, err
	}
	m := hmac.New(s.hash, key)
	m.Write(digest(s, transcript))
	return m.Sum(nil), nil
}

type trafficCipher struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newTrafficCipher(s suite, secret []byte) (*trafficCipher, error) {
	key, e := expandLabel(s, secret, "key", nil, s.keyLen)
	if e != nil {
		return nil, e
	}
	iv, e := expandLabel(s, secret, "iv", nil, 12)
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	aead, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	return &trafficCipher{aead: aead, iv: iv}, nil
}
func (c *trafficCipher) nonce() []byte {
	n := append([]byte(nil), c.iv...)
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], c.seq)
	for i := 0; i < 8; i++ {
		n[len(n)-8+i] ^= seq[i]
	}
	return n
}
func (c *trafficCipher) seal(content []byte, typ byte) ([]byte, error) {
	if c.seq == ^uint64(0) {
		return nil, errors.New("TLS sequence exhausted")
	}
	inner := append(append([]byte(nil), content...), typ)
	n := len(inner) + c.aead.Overhead()
	if n > wire.MaxRecord {
		return nil, errors.New("encrypted record too large")
	}
	header := []byte{23, 3, 3, byte(n >> 8), byte(n)}
	ciphertext := c.aead.Seal(nil, c.nonce(), inner, header)
	c.seq++
	return append(header, ciphertext...), nil
}
func (c *trafficCipher) open(payload []byte) (byte, []byte, error) {
	if c.seq == ^uint64(0) {
		return 0, nil, errors.New("TLS sequence exhausted")
	}
	n := len(payload)
	header := []byte{23, 3, 3, byte(n >> 8), byte(n)}
	inner, e := c.aead.Open(nil, c.nonce(), payload, header)
	if e != nil {
		return 0, nil, e
	}
	c.seq++
	for len(inner) > 0 && inner[len(inner)-1] == 0 {
		inner = inner[:len(inner)-1]
	}
	if len(inner) == 0 {
		return 0, nil, errors.New("missing TLS inner content type")
	}
	return inner[len(inner)-1], inner[:len(inner)-1], nil
}
