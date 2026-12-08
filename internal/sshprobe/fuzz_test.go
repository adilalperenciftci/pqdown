package sshprobe

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func FuzzReadPacket(f *testing.F) {
	f.Add([]byte{0, 0, 0, 12, 6, msgKexReply, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readPacket(bytes.NewReader(b)) })
}

func FuzzKexReplyParser(f *testing.F) {
	f.Add([]byte{msgKexReply})
	f.Add(appendString(appendString(appendString([]byte{msgKexReply}, []byte("key")), []byte("reply")), []byte("signature")))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || b[0] != msgKexReply {
			return
		}
		p := parser{b: b[1:]}
		_, _, _ = p.str(), p.str(), p.str()
	})
}

func FuzzHostKeySignatureBlobs(f *testing.F) {
	f.Add([]byte{}, []byte{})
	f.Add(appendString(nil, []byte("ssh-ed25519")), appendString(appendString(nil, []byte("ssh-ed25519")), []byte{0}))
	f.Fuzz(func(t *testing.T, key, sig []byte) {
		if len(key) > maxPacket || len(sig) > maxPacket {
			return
		}
		_, _ = verifyHostSignature(key, sig, make([]byte, 32))
		_ = hostKeyBits(key)
	})
}

func TestFuzzPacketSeed(t *testing.T) {
	var b [5]byte
	binary.BigEndian.PutUint32(b[:4], 12)
	b[4] = 6
	if _, err := readPacket(bytes.NewReader(b[:])); err == nil {
		t.Fatal("truncated packet accepted")
	}
}
