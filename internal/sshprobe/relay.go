package sshprobe

import (
	"bufio"
	"errors"
	"io"
	"net"
	"time"
)

// runWithChangedKexRelay changes only the first client KEXINIT. It forwards
// the rest of the unencrypted exchange unchanged and stops before NEWKEYS.
func runWithChangedKexRelay(address string, timeout time.Duration) (Exchange, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return Exchange{}, err
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		client, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer client.Close()
		server, err := net.DialTimeout("tcp", address, timeout)
		if err != nil {
			done <- err
			return
		}
		defer server.Close()
		deadline := time.Now().Add(timeout)
		_ = client.SetDeadline(deadline)
		_ = server.SetDeadline(deadline)
		go io.Copy(client, server)
		done <- forwardChangedKex(client, server)
	}()
	ex, runErr := runWithWireOffer(listener.Addr().String(), timeout,
		[]string{KexMLKEM768X25519, KexCurve25519}, hostKeyOffer,
		[]string{KexCurve25519})
	if runErr != nil {
		return ex, runErr
	}
	select {
	case relayErr := <-done:
		return ex, relayErr
	case <-time.After(timeout):
		return ex, errors.New("KEXINIT relay did not finish")
	}
}

func forwardChangedKex(client, server net.Conn) error {
	r := bufio.NewReader(client)
	banner, err := r.ReadBytes('\n')
	if err != nil {
		return err
	}
	if _, err = server.Write(banner); err != nil {
		return err
	}
	payload, err := readPacket(r)
	if err != nil {
		return err
	}
	changed, err := replaceKexOffer(payload, []string{KexCurve25519})
	if err != nil {
		return err
	}
	if err = writePacket(server, changed); err != nil {
		return err
	}
	_, err = io.Copy(server, r)
	return err
}
