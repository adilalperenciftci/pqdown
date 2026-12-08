package main

import (
	"net"
	"testing"
	"time"
)

func TestAuditDetectSSHWithPreamble(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write([]byte("This system is for authorized use only\r\n"))
		time.Sleep(20 * time.Millisecond)
		conn.Write([]byte("SSH-2.0-OpenSSH_10.2\r\n"))
	}()
	got, err := auditDetect(ln.Addr().String(), time.Second)
	if err != nil || got != "ssh" {
		t.Fatalf("kind=%q err=%v", got, err)
	}
}
