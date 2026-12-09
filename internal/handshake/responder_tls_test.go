package handshake

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/wire"
)

func TestTLSResponderTranscript(t *testing.T) {
	cases := []struct {
		name    string
		curves  []tls.CurveID
		want    string
		accepts bool
	}{
		{"baseline", []tls.CurveID{tls.X25519MLKEM768}, "control-pass", true},
		{"baseline-p384", []tls.CurveID{tls.SecP384r1MLKEM1024}, "control-pass", true},
		{"R1-short", []tls.CurveID{tls.X25519MLKEM768}, "pass", false},
		{"R3-zero", []tls.CurveID{tls.X25519MLKEM768}, "pass", false},
		{"R3-low-order", []tls.CurveID{tls.X25519MLKEM768}, "pass", false},
		{"R4-off-curve", []tls.CurveID{tls.SecP384r1MLKEM1024}, "pass", false},
		{"R5-unoffered", []tls.CurveID{tls.X25519MLKEM768}, "pass", false},
		{"R6-other-length", []tls.CurveID{tls.X25519MLKEM768}, "pass", false},
		{"R7-unoffered", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, "pass", false},
		{"R9-tls13-sentinel", []tls.CurveID{tls.X25519MLKEM768}, "control-pass", true},
		{"R9-tls12-sentinel", []tls.CurveID{tls.X25519}, "pass", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			certificate, err := makeTLSResponderCertificate()
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(certificate.root) {
				t.Fatal("test root was not parsed")
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			result := make(chan TLSResponderTrace, 1)
			go func() {
				server, err := listener.Accept()
				if err != nil {
					result <- TLSResponderTrace{Observation: err.Error()}
					return
				}
				result <- serveTLSConnection(server, tc.name, certificate)
			}()
			connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), &tls.Config{
				ServerName: "localhost", RootCAs: roots,
				MinVersion: tls.VersionTLS12, CurvePreferences: tc.curves,
			})
			if connection != nil {
				_ = connection.Close()
			}
			if (err == nil) != tc.accepts {
				t.Fatalf("handshake error = %v, accepts = %v", err, tc.accepts)
			}
			trace := <-result
			if trace.Verdict != tc.want {
				t.Fatalf("verdict = %q, want %q: %s", trace.Verdict, tc.want, trace.Observation)
			}
			if tc.accepts && !trace.ClientFinishedVerified {
				t.Fatal("accepted handshake without a verified client Finished")
			}
		})
	}
}

func FuzzTLSHelloGroups(f *testing.F) {
	f.Add([]byte{0, 2, 0, 29}, []byte{0, 0})
	f.Add([]byte{0, 4, 0x11, 0xec, 0, 29}, []byte{0, 4, 0x11, 0xec, 0, 0})
	f.Fuzz(func(t *testing.T, supported, shares []byte) {
		hello := wire.ClientHello{Extensions: []wire.Extension{
			{Type: 10, Data: supported}, {Type: 51, Data: shares},
		}}
		_, _, _ = tlsHelloGroups(hello)
	})
}

type tlsFuzzConn struct {
	net.Conn
	reader *bytes.Reader
}

func (c *tlsFuzzConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

func FuzzReadTLSClientHello(f *testing.F) {
	f.Add([]byte{22, 3, 3, 0, 0})
	f.Add([]byte{21, 3, 3, 0, 2, 2, 47})
	f.Fuzz(func(t *testing.T, raw []byte) {
		connection := &tlsResponderConn{Conn: &tlsFuzzConn{reader: bytes.NewReader(raw)}}
		_, _, _ = readTLSClientHello(connection)
	})
}

func FuzzTLSRecordInspection(f *testing.F) {
	f.Add([]byte{21, 3, 3, 0, 2, 2, 47})
	f.Add([]byte{22, 3, 1, 0, 0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		_ = hasTLSFatalAlert(raw)
		_ = clientAdvertisedTLS13(raw)
	})
}

func TestClassifyTLS13Marker(t *testing.T) {
	tests := []struct {
		name, observation, original, want string
		finished                          bool
	}{
		{"accepted", "client Finished verified", "", "control-pass", true},
		{"fatal alert", "client plaintext alert 022f before Finished", "pass", "stricter-than-required", false},
		{"unexplained close", "client closed", "", "inconclusive", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			trace := TLSResponderTrace{Observation: test.observation, Verdict: test.original, ClientFinishedVerified: test.finished}
			classifyTLS13Marker(&trace)
			if trace.Verdict != test.want {
				t.Fatalf("got %q, want %q", trace.Verdict, test.want)
			}
		})
	}
}
