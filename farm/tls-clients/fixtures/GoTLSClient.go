package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: go-tls-client PORT CA_FILE GROUPS")
		os.Exit(2)
	}
	var curves []tls.CurveID
	switch os.Args[3] {
	case "X25519MLKEM768":
		curves = []tls.CurveID{tls.X25519MLKEM768}
	case "X25519":
		curves = []tls.CurveID{tls.X25519}
	case "SecP384r1MLKEM1024":
		curves = []tls.CurveID{tls.SecP384r1MLKEM1024}
	case "X25519MLKEM768:X25519":
		curves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	case "X25519MLKEM768:X25519:SecP384r1MLKEM1024":
		curves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.SecP384r1MLKEM1024}
	default:
		fmt.Fprintln(os.Stderr, "unsupported group list")
		os.Exit(2)
	}
	pem, err := os.ReadFile(os.Args[2])
	if err != nil {
		panic(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		panic("empty CA file")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", "127.0.0.1:"+os.Args[1], &tls.Config{
		ServerName: "localhost", RootCAs: roots, MinVersion: tls.VersionTLS12,
		CurvePreferences: curves,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	fmt.Printf("version=%04x group=%s\n", state.Version, state.NegotiatedProtocol)
}
