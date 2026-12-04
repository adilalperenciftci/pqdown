package wire

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestClientHelloRoundTripPreservesExtensions(t *testing.T) {
	h := ClientHello{LegacyVersion: 0x0303, SessionID: []byte{1, 2, 3}, CipherSuites: []uint16{0x1301, 0x1302}, Extensions: []Extension{{Type: 10, Data: []byte{0, 2, 0, 29}}, {Type: 51, Data: []byte{0, 0}}, {Type: 10, Data: []byte{0, 2, 0, 23}}}}
	copy(h.Random[:], bytes.Repeat([]byte{0x5a}, 32))
	encoded, err := MarshalClientHello(h)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseClientHello(encoded)
	if err != nil {
		t.Fatal(err)
	}
	encoded2, err := MarshalClientHello(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, encoded2) {
		t.Fatalf("bytes changed: %s", hex.EncodeToString(encoded2))
	}
	if len(parsed.Extensions) != 3 || parsed.Extensions[2].Type != 10 {
		t.Fatal("extension order changed")
	}
}

func TestRecordBounds(t *testing.T) {
	if _, err := ReadRecord(bytes.NewReader([]byte{22, 3, 3, 0xff, 0xff})); err == nil {
		t.Fatal("accepted oversized record")
	}
	if _, err := ReadRecord(bytes.NewReader([]byte{22, 3, 3, 0, 2, 1})); err == nil {
		t.Fatal("accepted truncated record")
	}
}

func TestServerHelloRejectsTrailingBytes(t *testing.T) {
	var random [32]byte
	h := ServerHello{LegacyVersion: 0x0303, Random: random, CipherSuite: 0x1301, Extensions: []Extension{{Type: 43, Data: []byte{3, 4}}}}
	b, err := MarshalServerHello(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseServerHello(append(b, 0)); err == nil {
		t.Fatal("accepted trailing byte")
	}
}

func FuzzClientHello(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{3, 3, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		_, _ = ParseClientHello(b)
	})
}

type oneByteWriter struct{ bytes.Buffer }

func (w *oneByteWriter) Write(b []byte) (int, error) { return w.Buffer.Write(b[:1]) }

func TestWriteRecordHandlesShortWrites(t *testing.T) {
	w := new(oneByteWriter)
	if err := WriteRecord(w, 22, []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Bytes(), []byte{22, 3, 3, 0, 3, 1, 2, 3}) {
		t.Fatalf("record=%x", w.Bytes())
	}
}
