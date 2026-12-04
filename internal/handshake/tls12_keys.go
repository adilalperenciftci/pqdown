package handshake

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

func tls12PRF(secret []byte, label string, seed []byte, n int) []byte {
	full := append([]byte(label), seed...)
	mac := func(b []byte) []byte { h := hmac.New(sha256.New, secret); h.Write(b); return h.Sum(nil) }
	a := mac(full)
	out := make([]byte, 0, n)
	for len(out) < n {
		input := append(append([]byte(nil), a...), full...)
		out = append(out, mac(input)...)
		a = mac(a)
	}
	return out[:n]
}

type tls12Cipher struct {
	aead    cipher.AEAD
	fixedIV [4]byte
	seq     uint64
}

func newTLS12Cipher(key, iv []byte) (*tls12Cipher, error) {
	if len(iv) != 4 {
		return nil, errors.New("invalid TLS 1.2 fixed IV")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	c := &tls12Cipher{aead: aead}
	copy(c.fixedIV[:], iv)
	return c, nil
}
func (c *tls12Cipher) seal(typ byte, plain []byte) ([]byte, error) {
	if c.seq == ^uint64(0) {
		return nil, errors.New("TLS 1.2 sequence exhausted")
	}
	var explicit [8]byte
	binary.BigEndian.PutUint64(explicit[:], c.seq)
	nonce := append(c.fixedIV[:], explicit[:]...)
	aad := make([]byte, 0, 13)
	aad = append(aad, explicit[:]...)
	aad = append(aad, typ, 3, 3, byte(len(plain)>>8), byte(len(plain)))
	sealed := c.aead.Seal(nil, nonce, plain, aad)
	c.seq++
	return append(explicit[:], sealed...), nil
}
func (c *tls12Cipher) open(typ byte, payload []byte) ([]byte, error) {
	if len(payload) < 8+c.aead.Overhead() {
		return nil, errors.New("short TLS 1.2 ciphertext")
	}
	if c.seq == ^uint64(0) {
		return nil, errors.New("TLS 1.2 sequence exhausted")
	}
	nonce := append(c.fixedIV[:], payload[:8]...)
	length := len(payload) - 8 - c.aead.Overhead()
	var sequence [8]byte
	binary.BigEndian.PutUint64(sequence[:], c.seq)
	aad := make([]byte, 0, 13)
	aad = append(aad, sequence[:]...)
	aad = append(aad, typ, 3, 3, byte(length>>8), byte(length))
	plain, err := c.aead.Open(nil, nonce, payload[8:], aad)
	if err != nil {
		return nil, err
	}
	c.seq++
	return plain, nil
}
